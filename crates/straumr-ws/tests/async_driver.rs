//! The tokio driver: both roles over real and in-memory streams, the two
//! halves against each other, cancellation, the end of a connection, timers
//! on a paused clock, and peers that misbehave.

#![cfg(feature = "tokio")]

mod common;

use std::{
    future::{Future, poll_fn},
    io,
    pin::{Pin, pin},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use common::{client_frame, close_payload, raw, server_frame};
use futures_util::{SinkExt, StreamExt, stream};
use straumr_ws::{
    AcceptPolicy, ClientHandshake, CloseCode, Connection, Error, HandshakeError, Keepalive, Limits,
    Message, PreparedMessage, WsError,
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
    Message::Close(Some((CloseCode::NORMAL, String::new())))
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
        .with_header("authorization", b"Bearer t");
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
    ws.send(Message::Ping(b"p".to_vec())).await.unwrap();
    assert_eq!(next(&mut ws).await, Message::Pong(b"p".to_vec()));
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
            Message::Ping(b"p".to_vec()),
            Message::Close(Some((CloseCode::NORMAL, "done".into())))
        ]
    );
}

#[tokio::test]
async fn test_async_refusals_reach_both_ends() {
    let (a, b) = duplex(4096);
    let hs = ClientHandshake::try_new()
        .unwrap()
        .with_origin("https://evil.example");
    let (s, c) = tokio::join!(ws::accept(a), ws::connect_with(b, "a.example", "/", &hs));
    assert!(matches!(
        s.unwrap_err(),
        Error::Handshake(HandshakeError::OriginRefused)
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
        Message::Ping(b"ping".to_vec()),
        Message::Pong(vec![]),
        Message::Binary(vec![1, 2, 3, 4]),
        Message::Text("a".repeat(200)),
        Message::Close(Some((CloseCode::NORMAL, "bye".into()))),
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
                    Connection::client_with_seed([9; 32])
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
#[tokio::test]
async fn test_async_split_both_ways_through_a_small_pipe() {
    async fn run(
        mut recv: RecvHalf<DuplexStream>,
        mut send: SendHalf<DuplexStream>,
    ) -> Vec<Message> {
        let sender = tokio::spawn(async move {
            for i in 0..100usize {
                send.send(Message::Ping(vec![u8::try_from(i).unwrap()]))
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
#[tokio::test]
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
            Message::Ping(b"p".to_vec())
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
    input: Vec<u8>,
    output: Vec<u8>,
    write_at_most: usize,
    /// No limit when 0.
    read_at_most: usize,
    written_calls: usize,
    interrupted_reads: bool,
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
    fail_shutdown: bool,
    stuck_write: bool,
    stuck_flush: bool,
    stuck_shutdown: bool,
    fail_write: bool,
    fail_flush: bool,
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
        if s.interrupted_reads {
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
        if s.fail_flush {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        if s.interrupts > 0 {
            s.interrupts -= 1;
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        if s.stuck_flush || s.writes_left == Some(0) {
            s.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.0.lock().unwrap();
        if s.interrupts > 0 {
            s.interrupts -= 1;
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        s.shutdowns += 1;
        if s.fail_shutdown {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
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

#[tokio::test]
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

#[tokio::test(start_paused = true)]
async fn test_async_client_shutdown_on_failure_or_expiry() {
    for failed in [true, false] {
        let stream = Eager::default();
        stream.set(|s| {
            s.input = if failed {
                client_frame(0x1, true, b"masked")
            } else {
                server_frame(0x8, true, b"")
            };
            s.write_at_most = 64;
        });
        let conn = Connection::client_with_seed([1; 32]);
        let mut ws = WebSocket::from_upgraded(stream.clone(), &[], conn);
        if failed {
            assert!(matches!(
                ws.recv().await,
                Some(Err(Error::Protocol(WsError::MaskedFrame)))
            ));
        } else {
            assert!(next(&mut ws).await.is_close());
            assert_eq!(stream.0.lock().unwrap().shutdowns, 0);
            assert!(!ws.connection().should_close_transport());
            let start = Instant::now();
            ws.finish().await.unwrap();
            assert_eq!(start.elapsed(), Duration::from_secs(5));
        }
        assert!(ws.connection().should_close_transport());
        assert_eq!(stream.0.lock().unwrap().shutdowns, 1);
    }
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

/// The same for this end's own failure, whose Close sits in the stream.
#[tokio::test(start_paused = true)]
async fn test_async_stuck_flush_cannot_hold_a_failure() {
    let stream = Eager::default();
    stream.set(|s| {
        s.input = server_frame(0x1, true, b"unmasked");
        s.write_at_most = 64;
        s.stuck_flush = true;
    });
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
    let start = Instant::now();
    assert!(matches!(
        ws.recv().await,
        Some(Err(Error::Protocol(WsError::UnmaskedFrame)))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(5));
    assert_eq!(stream.output(), [0x88, 2, 0x03, 0xEA]);
    // One error ends the connection, and is the only one.
    assert!(ws.recv().await.is_none());
    // A graceful shutdown could flush the abandoned bytes.
    ws.finish().await.unwrap();
    assert_eq!(stream.0.lock().unwrap().shutdowns, 0);
}

#[tokio::test]
async fn test_async_failed_echo_is_reported_after_the_close() {
    let failing: [fn(&mut EagerState); 2] = [|s| s.fail_write = true, |s| s.fail_flush = true];
    for fail in failing {
        let stream = Eager::default();
        stream.set(|s| {
            // A whole message first: a dead stream does not cost it.
            s.input = [
                client_frame(0x9, true, b"p"),
                client_frame(0x1, true, b"last words"),
                client_frame(0x8, true, b""),
            ]
            .concat();
            s.write_at_most = 64;
            fail(s);
        });
        let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
        assert_eq!(next(&mut ws).await, Message::Ping(b"p".to_vec()));
        assert_eq!(next(&mut ws).await, Message::text("last words"));
        assert_eq!(next(&mut ws).await, Message::Close(None));
        assert!(matches!(ws.recv().await, Some(Err(Error::Io(_)))));
        assert!(ws.recv().await.is_none());
        assert!(matches!(ws.send("x").await, Err(Error::Io(_))));
    }
}

/// The echo itself fails, with nothing written before it.
#[tokio::test]
async fn test_async_failure_on_the_echo_alone() {
    for flush in [false, true] {
        let stream = Eager::default();
        stream.set(|s| {
            s.input = client_frame(0x8, true, b"");
            s.write_at_most = 64;
            s.fail_write = !flush;
            s.fail_flush = flush;
        });
        let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
        assert_eq!(next(&mut ws).await, Message::Close(None));
        assert!(matches!(ws.recv().await, Some(Err(Error::Io(_)))));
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

/// A peer that ignores this end's Close and goes on talking is cut off too.
#[tokio::test(start_paused = true)]
async fn test_async_talkative_peer_cannot_outlive_the_close() {
    let stream = Eager::default();
    stream.set(|s| {
        s.write_at_most = 64;
        s.endless = client_frame(0x1, true, b"more");
    });
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    ws.close(CloseCode::NORMAL, "").await.unwrap();
    let start = Instant::now();
    let error = loop {
        match ws.recv().await.unwrap() {
            Ok(m) => assert_eq!(m, Message::text("more")),
            Err(e) => break e,
        }
        tokio::time::advance(Duration::from_millis(500)).await;
        assert!(
            start.elapsed() <= Duration::from_secs(5),
            "data after the deadline"
        );
    };
    assert!(matches!(error, Error::Protocol(WsError::CloseTimeout)));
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
        s.fail_shutdown = true;
    });
    let conn = Connection::client_with_seed([1; 32]);
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], conn);
    assert!(next(&mut ws).await.is_close());
    assert!(matches!(ws.finish().await, Err(Error::Io(_))));
    // Trying again does not make it one that worked, until it does.
    assert!(matches!(ws.finish().await, Err(Error::Io(_))));
    stream.set(|s| s.fail_shutdown = false);
    ws.finish().await.unwrap();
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

/// An overdue frame in front of the Close does not end the search for it,
/// wherever the stream cuts it.
#[tokio::test(start_paused = true)]
async fn test_async_late_search_passes_an_overdue_frame() {
    let frame = client_frame(0x1, true, &[b'x'; 100]);
    let stream = Eager::default();
    stream.set(|s| {
        s.write_at_most = 64;
        s.input = frame[..10].to_vec();
    });
    let keepalive = Keepalive::new().with_message_timeout(Duration::from_secs(5));
    let conn = Connection::server().with_keepalive(keepalive);
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], conn);
    assert!(once(pin!(ws.recv())).await.is_pending());
    ws.close(CloseCode::NORMAL, "").await.unwrap();
    sleep(Duration::from_secs(6)).await;
    stream.set(|s| {
        s.read_at_most = 20;
        s.input = frame[10..].to_vec();
        s.input
            .extend(client_frame(0x8, true, &close_payload(1000, "")));
    });
    assert_eq!(next(&mut ws).await, normal());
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

/// The clock of an unfinished frame runs while closing, too.
#[tokio::test(start_paused = true)]
async fn test_async_partial_frame_while_closing_without_a_close_timeout() {
    let (stream, mut peer) = duplex(64);
    let conn =
        Connection::server().with_keepalive(Keepalive::new().with_close_timeout(Duration::MAX));
    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
    ws.close(CloseCode::NORMAL, "").await.unwrap();
    peer.write_all(&client_frame(0x1, true, b"x")[..3])
        .await
        .unwrap();
    let start = Instant::now();
    assert!(matches!(
        ws.recv().await,
        Some(Err(Error::Protocol(WsError::MessageTimeout)))
    ));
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
        Message::Ping(b"p".to_vec())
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

/// After the deadline of this end's Close nothing more is written.
#[tokio::test(start_paused = true)]
async fn test_async_nothing_is_written_after_the_close_deadline() {
    let stream = Eager::default();
    stream.set(|s| {
        s.stuck_write = true;
        s.write_at_most = 64;
    });
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
    assert!(
        once(pin!(ws.close(CloseCode::NORMAL, "")))
            .await
            .is_pending()
    );
    sleep(Duration::from_secs(6)).await;
    stream.set(|s| {
        s.stuck_write = false;
        s.input = client_frame(0x1, true, b"late");
    });
    let mut buffer = b"keep this".to_vec();
    assert!(matches!(
        ws.recv_into(&mut buffer).await,
        Some(Err(Error::Protocol(WsError::CloseTimeout)))
    ));
    assert_eq!(buffer, b"keep this");
    assert!(stream.output().is_empty());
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
        Message::Close(Some((CloseCode::POLICY_VIOLATION, "no".into())))
    );
    assert!(matches!(ws.recv().await, Some(Err(Error::Io(_)))));
    assert!(ws.recv().await.is_none());

    // With nothing there, the failure is the answer, at once.
    let stream = Eager::default();
    stream.set(|s| s.fail_write = true);
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    assert!(matches!(ws.send("x").await, Err(Error::Io(_))));
    let failed = once(pin!(ws.recv())).await;
    assert!(matches!(failed, Poll::Ready(Some(Err(Error::Io(_))))));
    assert!(ws.recv().await.is_none());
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

/// A peer that answered in time is not blamed for a caller that came late.
#[tokio::test(start_paused = true)]
async fn test_async_answered_close_read_late_is_clean() {
    let stream = Eager::default();
    stream.set(|s| s.write_at_most = 64);
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
    ws.close(CloseCode::NORMAL, "").await.unwrap();
    stream.set(|s| s.input = client_frame(0x8, true, &close_payload(1000, "")));
    sleep(Duration::from_secs(6)).await;
    assert_eq!(next(&mut ws).await, normal());
    assert!(ws.recv().await.is_none());
    assert_eq!(stream.0.lock().unwrap().shutdowns, 1);
}

/// A caller that comes back late still finds the Close behind what came before
/// it, a byte at a time.
#[tokio::test(start_paused = true)]
async fn test_async_close_behind_a_backlog_is_found_late() {
    let stream = Eager::default();
    stream.set(|s| s.write_at_most = 64);
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
    ws.close(CloseCode::NORMAL, "").await.unwrap();
    stream.set(|s| {
        s.read_at_most = 1;
        s.input = [
            client_frame(0x1, true, b"m").repeat(80),
            client_frame(0x8, true, &close_payload(1000, "")),
        ]
        .concat();
    });
    sleep(Duration::from_secs(6)).await;
    assert_eq!(next(&mut ws).await, normal());
    assert!(ws.recv().await.is_none());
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
    let conn = Connection::server()
        .with_limits(Limits::new().with_max_output(20))
        .with_keepalive(Keepalive::new().with_ping_interval(Duration::from_secs(1)));
    let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn).split();
    poll_fn(|cx| SinkExt::poll_ready_unpin(&mut send, cx))
        .await
        .unwrap();
    assert_eq!(
        recv.recv().await.unwrap().unwrap(),
        Message::Ping(b"a".to_vec())
    );
    assert!(timeout(Duration::from_secs(2), recv.recv()).await.is_err());
    stream.set(|s| s.input = client_frame(0x9, true, b"b"));
    assert_eq!(
        recv.recv().await.unwrap().unwrap(),
        Message::Ping(b"b".to_vec())
    );
    SinkExt::start_send_unpin(&mut send, Message::text("x".repeat(18))).unwrap();
    stream.set(|s| s.stuck_write = false);
    SinkExt::<Message>::flush(&mut send).await.unwrap();
    let frames = common::decode_frames(&stream.output());
    let codes: Vec<u8> = frames.iter().map(|f| f.0.as_u8()).collect();
    assert_eq!(codes, [0xA, 0x9, 0xA, 0x1]);
}

/// The whole of a protocol failure whose writes fail too: the first failure is
/// the one that is told.
#[tokio::test]
async fn test_async_write_failure_comes_before_what_follows_it() {
    let after: [fn(&mut EagerState); 2] = [
        |s| s.eof = true,
        |s| s.input = server_frame(0x1, true, b"unmasked"),
    ];
    for then in after {
        let stream = Eager::default();
        stream.set(|s| {
            s.fail_write = true;
            then(s);
        });
        let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
        assert!(ws.send("x").await.is_err());
        assert!(matches!(ws.recv().await, Some(Err(Error::Io(_)))));
        assert!(ws.recv().await.is_none());
    }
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
        .with_ping_interval(Duration::from_secs(30))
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

/// Time the application spends between two receives is not the peer's.
#[tokio::test(start_paused = true)]
async fn test_async_slow_application_is_not_an_idle_peer() {
    let (stream, mut peer) = duplex(4096);
    let conn = Connection::server()
        .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(10)));
    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
    let two = [client_frame(0x1, true, b"a"), client_frame(0x1, true, b"b")].concat();
    peer.write_all(&two).await.unwrap();
    assert_eq!(next(&mut ws).await, Message::text("a"));
    sleep(Duration::from_secs(60)).await;
    peer.write_all(&client_frame(0x1, true, b"c"))
        .await
        .unwrap();
    assert_eq!(next(&mut ws).await, Message::text("b"));
    sleep(Duration::from_secs(60)).await;
    assert_eq!(next(&mut ws).await, Message::text("c"));
    let start = Instant::now();
    assert!(ws.recv().await.unwrap().is_err());
    assert_eq!(start.elapsed(), Duration::from_secs(10));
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

#[tokio::test]
async fn test_async_hostile_peers_get_the_right_close_code() {
    let small = Limits::new().with_max_frame(1000).with_max_message(2500);
    let over = [
        client_frame(0x2, false, &[0; 1000]),
        client_frame(0x0, false, &[0; 1000]),
        client_frame(0x0, true, &[0; 501]),
    ]
    .concat();
    let cases: [(Vec<u8>, WsError, u16); 9] = [
        (server_frame(0x1, true, b"x"), WsError::UnmaskedFrame, 1002),
        (raw(0xC1, true, b"x"), WsError::ReservedBits, 1002),
        (raw(0x83, true, b"x"), WsError::ReservedOpcode, 1002),
        (
            client_frame(0x9, false, b"x"),
            WsError::FragmentedControl,
            1002,
        ),
        (
            client_frame(0x0, true, b"x"),
            WsError::UnexpectedContinuation,
            1002,
        ),
        (client_frame(0x1, true, b"\xff"), WsError::InvalidUtf8, 1007),
        (
            client_frame(0x2, true, &[0; 1001]),
            WsError::FrameTooLarge,
            1009,
        ),
        (over, WsError::MessageTooLarge, 1009),
        (
            client_frame(0x8, true, &[3]),
            WsError::InvalidClosePayload,
            1002,
        ),
    ];
    for (wire, error, code) in cases {
        let (stream, mut peer) = duplex(8192);
        peer.write_all(&wire).await.unwrap();
        let conn = Connection::server().with_limits(small);
        let mut ws = WebSocket::from_upgraded(stream, &[], conn);
        match ws.recv().await {
            Some(Err(Error::Protocol(e))) => assert_eq!(e, error),
            other => panic!("{other:?}"),
        }
        assert!(ws.recv().await.is_none());
        drop(ws);
        let mut answer = Vec::new();
        let _ = peer.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, server_frame(0x8, true, &code.to_be_bytes()));
    }
    // A stream that ends without a Close, between messages and inside one.
    for wire in [vec![], client_frame(0x1, true, b"cut")[..5].to_vec()] {
        let (stream, mut peer) = duplex(64);
        peer.write_all(&wire).await.unwrap();
        drop(peer);
        assert!(matches!(
            server(stream).recv().await,
            Some(Err(Error::Protocol(WsError::UnexpectedEof)))
        ));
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
        Message::Close(Some((CloseCode::MESSAGE_TOO_BIG, String::new())))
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
    assert!(matches!(
        ws.recv().await,
        Some(Err(Error::Protocol(WsError::MessageTooLarge)))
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
