//! The two halves of the tokio driver under every order of events a random
//! scheduler finds. A task is polled only when it was woken, and the stream
//! keeps one waker for each direction, the last, as the traits allow. The
//! clock stands still, so no timeout covers for a wake that was lost: when
//! nothing is left to happen, everything must have arrived.

#![cfg(feature = "tokio")]

use std::{
    collections::VecDeque,
    future::Future,
    io,
    pin::{Pin, pin},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use straumr_ws::frame::ControlPayload;
use straumr_ws::{
    CloseCode, Connection, Event, Message, State,
    tokio::{RecvHalf, SendHalf, WebSocket},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// xorshift64*.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        straumr_test_support::random::xorshift64_star(&mut self.0)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from((self.next() >> 33) % n.max(1) as u64).unwrap()
    }
}

#[derive(Default)]
struct Pipe {
    input: VecDeque<u8>,
    output: VecDeque<u8>,
    capacity: usize,
    /// A flush waits for the output to be taken.
    strict_flush: bool,
    shut: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

#[derive(Clone)]
struct Stream(Arc<Mutex<Pipe>>);

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut p = self.0.lock().unwrap();
        if p.input.is_empty() {
            p.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = p.input.len().min(buf.remaining());
        let bytes: Vec<u8> = p.input.drain(..n).collect();
        buf.put_slice(&bytes);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut p = self.0.lock().unwrap();
        assert!(!p.shut, "a write after the shutdown");
        let n = bytes.len().min(p.capacity - p.output.len());
        if n == 0 {
            p.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        p.output.extend(&bytes[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut p = self.0.lock().unwrap();
        if p.strict_flush && !p.output.is_empty() {
            p.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_ref().get_ref().clone().flushed(cx));
        self.0.lock().unwrap().shut = true;
        Poll::Ready(Ok(()))
    }
}

impl Stream {
    fn flushed(mut self, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self).poll_flush(cx).map(drop)
    }
}

/// A task's waker: it is runnable.
struct Flag(AtomicBool);

impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn flag() -> (Arc<Flag>, Waker) {
    let f = Arc::new(Flag(AtomicBool::new(true)));
    (Arc::clone(&f), Waker::from(f))
}

async fn send_all(
    mut send: SendHalf<Stream>,
    messages: Vec<Message>,
    close: bool,
    flush: bool,
    waited: &mut bool,
) {
    for m in messages {
        if flush {
            use futures_util::SinkExt;
            std::future::poll_fn(|cx| SinkExt::poll_ready_unpin(&mut send, cx))
                .await
                .unwrap();
            send.set_keepalive(straumr_ws::Keepalive::new());
            SinkExt::start_send_unpin(&mut send, m).unwrap();
            send.flush().await.unwrap();
        } else {
            let mut feed = pin!(send.feed(m));
            std::future::poll_fn(|cx| {
                let result = feed.as_mut().poll(cx);
                *waited |= result.is_pending();
                result
            })
            .await
            .unwrap();
        }
    }
    send.flush().await.unwrap();
    if close {
        send.close(CloseCode::NORMAL, "").await.unwrap();
    }
}

/// One `recv`, dropped again if it waits.
fn step(recv: &mut RecvHalf<Stream>, waker: &Waker) -> Poll<Option<Message>> {
    pin!(recv.recv())
        .poll(&mut Context::from_waker(waker))
        .map(|m| m.map(Result::unwrap))
}

fn run(seed: u64, constrained: bool) -> bool {
    let mut rng = Rng(seed | 1);
    let text = |rng: &mut Rng| {
        let n = [0, 3, 130, 5000][rng.below(4)];
        Message::Text("x".repeat(rng.below(n + 1)))
    };
    let pipe = Arc::new(Mutex::new(Pipe {
        capacity: [1, 7, 64, 4096][rng.below(4)],
        strict_flush: rng.below(2) == 0,
        ..Pipe::default()
    }));
    let mut outgoing: Vec<Message> = (0..rng.below(8)).map(|_| text(&mut rng)).collect();
    let mut script: VecDeque<Message> = (0..rng.below(10))
        .map(|i| match rng.below(2) {
            0 => Message::Ping(
                ControlPayload::new(&[i.to_le_bytes()[0]; 125][..rng.below(126)]).unwrap(),
            ),
            _ => text(&mut rng),
        })
        .collect();
    let server_closes = constrained || rng.below(2) == 0;
    let mut connection = Connection::server();
    if constrained {
        script.push_front(Message::text("before close"));
        outgoing.extend([Message::text("a".repeat(256)), Message::text("b")]);
        connection = connection.with_limits(straumr_ws::Limits::new().with_send_ahead(0));
    }
    // Allow a drain and wake per byte plus polls for framing, automatic
    // replies and shutdown, even if every transfer is as short as possible.
    let bytes = script
        .iter()
        .chain(&outgoing)
        .map(|m| m.as_text().map_or(125, str::len) + 14)
        .sum::<usize>();
    let budget = 32 * (bytes + pipe.lock().unwrap().capacity + 256);
    let sent_to_us: Vec<Message> = script.iter().cloned().collect();

    let mut peer = straumr_test_ws::client([3; 32]);
    let mut peer_got = Vec::new();
    let ws = WebSocket::from_upgraded(Stream(Arc::clone(&pipe)), &[], connection);
    let (mut recv, mut send) = ws.split();
    // Reuniting retires a split registration before the next split can wake.
    if seed.is_multiple_of(3) {
        let (flag, waker) = flag();
        assert!(step(&mut recv, &waker).is_pending());
        let ws = recv
            .reunite(send)
            .unwrap_or_else(|_| panic!("matching halves"));
        (recv, send) = ws.split();
        drop(flag);
    }
    let (recv_flag, recv_waker) = flag();
    let (send_flag, send_waker) = flag();
    let flush = !constrained && rng.below(2) == 0;
    let mut waited = false;
    let mut sender = Some(Box::pin(send_all(
        send,
        outgoing.clone(),
        server_closes,
        flush,
        &mut waited,
    )));
    let mut got = Vec::new();
    let mut receiving = true;

    for turn in 0.. {
        assert!(
            turn < budget,
            "seed {seed}, constrained={constrained}: {turn} turns, peer {:?}, remaining {}, received {}, sent {}, sender active {}, receiving {receiving}",
            peer.state(),
            script.len(),
            got.len(),
            peer_got.len(),
            sender.is_some()
        );
        if turn == 1 {
            recv.set_keepalive(
                straumr_ws::Keepalive::new().with_idle_timeout(std::time::Duration::from_secs(60)),
            );
        }
        // Everything that can happen next.
        let mut next = Vec::new();
        if receiving && recv_flag.0.load(Ordering::SeqCst) {
            next.push(0);
        }
        if (!constrained || !got.is_empty())
            && sender.is_some()
            && send_flag.0.load(Ordering::SeqCst)
        {
            next.push(1);
        }
        if !pipe.lock().unwrap().output.is_empty() {
            next.push(2);
        }
        if peer.buffered_output() > 0 {
            next.push(3);
        }
        let done = peer_got.len() == outgoing.len() && !server_closes;
        if peer.state() == State::Open && (!script.is_empty() || done) {
            next.push(4);
        }
        if next.is_empty() {
            break;
        }
        match next[rng.below(next.len())] {
            0 => {
                recv_flag.0.store(false, Ordering::SeqCst);
                match step(&mut recv, &recv_waker) {
                    Poll::Ready(Some(m)) => {
                        got.push(m);
                        // The task goes on by itself.
                        recv_flag.0.store(true, Ordering::SeqCst);
                    }
                    Poll::Ready(None) => receiving = false,
                    Poll::Pending => {}
                }
            }
            1 => {
                send_flag.0.store(false, Ordering::SeqCst);
                let mut cx = Context::from_waker(&send_waker);
                let polled = sender.as_mut().unwrap().as_mut().poll(&mut cx);
                if polled.is_ready() {
                    sender = None;
                }
            }
            2 => {
                let (bytes, waker) = {
                    let mut p = pipe.lock().unwrap();
                    let n = 1 + rng.below(p.output.len());
                    (p.output.drain(..n).collect::<Vec<u8>>(), p.writer.take())
                };
                peer.feed_all(&bytes);
                loop {
                    match peer.poll().unwrap() {
                        Event::Text(t) => peer_got.push(Message::text(t)),
                        Event::NeedInput | Event::Closed => break,
                        _ => {}
                    }
                }
                if let Some(w) = waker {
                    w.wake();
                }
            }
            3 => {
                let n = 1 + rng.below(peer.buffered_output());
                let waker = {
                    let mut p = pipe.lock().unwrap();
                    p.input.extend(&peer.output()[..n]);
                    p.reader.take()
                };
                peer.advance_output(n).unwrap();
                if let Some(w) = waker {
                    w.wake();
                }
            }
            _ => match script.pop_front() {
                Some(m) => peer.send(&m).unwrap(),
                None => peer.close(CloseCode::NORMAL, "").unwrap(),
            },
        }
    }
    assert!(sender.is_none(), "seed {seed}: the sender sleeps");
    assert!(!receiving, "seed {seed}: the receiver sleeps");
    assert_eq!(peer_got, outgoing, "seed {seed}");
    assert_eq!(peer.state(), State::Closed, "seed {seed}");
    assert!(pipe.lock().unwrap().shut, "seed {seed}");
    assert!(got.pop().is_some_and(|m| m.is_close()), "seed {seed}");
    if constrained {
        assert_eq!(
            got.first(),
            Some(&Message::text("before close")),
            "seed {seed}"
        );
    }
    if server_closes {
        assert!(sent_to_us.starts_with(&got), "seed {seed}");
    } else {
        assert_eq!(got, sent_to_us, "seed {seed}");
    }
    drop(sender);
    waited
}

#[tokio::test(start_paused = true)]
async fn test_async_model_feed_waits_before_closing() {
    let mut waits = 0;
    for seed in 0..64 {
        waits += usize::from(run(seed, true));
    }
    assert!(waits > 0, "no feed needed a wake");
}

/// One test for each batch of seeds, so that each stays short. What a batch
/// runs follows from this list alone.
macro_rules! batches {
    ($($name:ident)*) => {
        #[allow(non_camel_case_types)] // Each is named after its test.
        #[derive(Clone, Copy)]
        enum Batch {
            $($name),*
        }

        const BATCHES: &[Batch] = &[$(Batch::$name),*];

        $(
            #[test]
            fn $name() {
                run_batch(Batch::$name);
            }
        )*
    };
}

batches! {
    test_async_model_every_wake_arrives_0
    test_async_model_every_wake_arrives_1
    test_async_model_every_wake_arrives_2
    test_async_model_every_wake_arrives_3
    test_async_model_every_wake_arrives_4
    test_async_model_every_wake_arrives_5
}

// With fewer seeds a batch would pass without a case.
const _: () = assert!(model_settings::MODEL_SEEDS.least == BATCHES.len() as u64);

impl Batch {
    /// Its share of the seeds below `seeds`.
    fn share(self, seeds: u64) -> impl Iterator<Item = u64> {
        (self as u64..seeds).step_by(BATCHES.len())
    }
}

#[test]
fn test_async_model_batches_share_every_seed() {
    let least = model_settings::MODEL_SEEDS.least;
    for seeds in least..=3 * least {
        let mut runs = vec![0; usize::try_from(seeds).unwrap()];
        for batch in BATCHES {
            assert!(batch.share(seeds).next().is_some(), "{seeds}");
            for seed in batch.share(seeds) {
                runs[usize::try_from(seed).unwrap()] += 1;
            }
        }
        assert!(runs.iter().all(|times| *times == 1), "{seeds}: {runs:?}");
    }
}

fn run_batch(batch: Batch) {
    static SEEDS: OnceLock<u64> = OnceLock::new();
    let seeds = *SEEDS.get_or_init(|| model_settings::MODEL_SEEDS.read());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    let _guard = runtime.enter();
    for seed in batch.share(seeds) {
        run(
            seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x5DEE_CE66,
            false,
        );
    }
}

#[path = "support/model_settings.rs"]
mod model_settings;
#[path = "support/test_env.rs"]
mod test_env;
