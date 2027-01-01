//! 10,000 server connections through the async driver, in one process over
//! in-memory streams: what each costs this crate while idle, and a broadcast
//! that reaches all of them. `brokkr bench ws-idle` measures the same over
//! TCP, with a client process, where the system's share shows too.
//!
//! The allocator counts the whole process, so measure in a child.

use std::{
    future::poll_fn,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Poll,
    time::Duration,
};

use straumr_ws::{
    Connection, ConnectionOptions, Keepalive, Message, PreparedMessage,
    tokio::{RecvHalf, WebSocket},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::broadcast,
};

use straumr_test_base::Heap;
use straumr_test_wait::paused;

#[global_allocator]
static GLOBAL: Heap = Heap::new();

const CONNECTIONS: usize = 10_000;

fn heap() -> usize {
    GLOBAL.current()
}

/// Uses both directions of a pipe once. Their buffers, and on some systems
/// their locks, are allocated on first use, and are not this crate's.
async fn warm(a: &mut DuplexStream, b: &mut DuplexStream) {
    let mut got = HI;
    a.write_all(&HI).await.unwrap();
    let _ = b.read_exact(&mut got).await.unwrap();
    b.write_all(&HI).await.unwrap();
    let _ = a.read_exact(&mut got).await.unwrap();
}

/// A masked "hi", and its echo.
const HI: [u8; 8] = [0x81, 0x82, 0, 0, 0, 0, b'h', b'i'];

async fn serve(
    mut ws: WebSocket<DuplexStream>,
    mut updates: broadcast::Receiver<PreparedMessage>,
    served: Arc<AtomicUsize>,
) {
    loop {
        tokio::select! {
            message = ws.recv() => match message {
                Some(Ok(message)) if message.is_data() => ws.send(message).await.unwrap(),
                Some(Ok(_)) => {}
                _ => break,
            },
            update = updates.recv() => ws.send(&update.unwrap()).await.unwrap(),
        }
    }
    let _ = served.fetch_add(1, Ordering::SeqCst);
}

/// Holds the room of its largest state to the end, also that of the opening.
async fn open_and_serve(
    stream: DuplexStream,
    updates: broadcast::Receiver<PreparedMessage>,
    served: Arc<AtomicUsize>,
) {
    if let Ok(ws) = straumr_ws::tokio::accept(stream).await {
        serve(ws, updates, served).await;
    }
}

straumr_test_wait::isolated_test!(
    test_ten_thousand_idle_connections,
    measure,
    3 * straumr_test_wait::patience()
);

#[tokio::main(flavor = "current_thread", start_paused = true)]
#[expect(
    clippy::print_stdout,
    reason = "report heap measurements per connection"
)]
async fn measure() {
    let (send, _) = broadcast::channel::<PreparedMessage>(4);
    let done = Arc::new(AtomicUsize::new(0));
    let mut peers = Vec::with_capacity(CONNECTIONS);
    let mut streams = Vec::with_capacity(CONNECTIONS);
    for _ in 0..CONNECTIONS {
        let (mut a, mut b) = duplex(1024);
        warm(&mut a, &mut b).await;
        b.write_all(&HI).await.unwrap();
        peers.push(b);
        streams.push(a);
    }
    let mut size = 0;
    let before = heap();
    for stream in streams.drain(..) {
        let ws = WebSocket::from_upgraded(stream, &[], Connection::server()).unwrap();
        let task = serve(ws, send.subscribe(), Arc::clone(&done));
        size = size_of_val(&task);
        drop(tokio::spawn(task));
    }
    // Every connection has received and sent: not only fresh ones are small.
    for peer in &mut peers {
        let mut echo = [0; 4];
        let _ = peer.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, [0x81, 2, b'h', b'i']);
    }
    paused::settle().await;
    let idle = (heap() - before) / CONNECTIONS;
    println!("heap per idle connection: {idle} bytes, task included ({size} before tokio's part)");
    let (a, _b) = duplex(64);
    let whole = size_of_val(&open_and_serve(a, send.subscribe(), Arc::clone(&done)));
    println!("a task that opens and serves: {whole} bytes before tokio's part");
    // Room for a buffer to read the head into would be 4096 bytes more.
    assert!(whole <= 4096, "{whole}");
    // An `async fn` holds two of these for each socket it is given.
    assert!(size_of::<WebSocket<DuplexStream>>() <= 2 * size_of::<usize>());
    // More than Linux needs: tokio rounds a task up to 128 bytes, and a `Mutex`
    // on macOS allocates its lock.
    assert!(idle <= 1536, "{idle} bytes per idle connection");

    // Idle means idle: nothing is polled, nothing allocated.
    let allocations = GLOBAL.requests();
    paused::pass(Duration::from_millis(200)).await;
    let idle_allocations = GLOBAL.requests() - allocations;
    assert!(idle_allocations < 10, "{idle_allocations} while idle");

    let update = PreparedMessage::new(r#"{"type":"entity","id":1}"#, &Default::default()).unwrap();
    let frame = update.as_bytes().to_vec();
    assert_eq!(send.send(update).unwrap(), CONNECTIONS);
    for peer in &mut peers {
        let mut got = vec![0; frame.len()];
        let _ = peer.read_exact(&mut got).await.unwrap();
        assert_eq!(got, frame);
    }
    paused::settle().await;
    let after = (heap() - before) / CONNECTIONS;
    println!("after a broadcast: {after} bytes");
    assert!(after <= idle + 256, "{after} bytes after a broadcast");

    // Peers stuck in the middle of a frame header hold one small buffer each,
    // and the timer that will end them.
    for peer in &mut peers {
        peer.write_all(&HI[..5]).await.unwrap();
    }
    paused::settle().await;
    let partial = (heap() - before) / CONNECTIONS;
    println!("with a partial frame: {partial} bytes");
    assert!(partial <= after + 4096 + 256, "{partial}");

    drop(peers);
    paused::settle().await;
    assert_eq!(done.load(Ordering::SeqCst), CONNECTIONS);

    // The timer is there only with a keepalive, and the size of the halves.
    let base = heap();
    let (mut a, mut b) = duplex(64);
    warm(&mut a, &mut b).await;
    let held = heap() - base;
    let conn =
        ConnectionOptions::new()
            .with_keepalive(Keepalive::new().with_ping_interval(
                straumr_ws::NonZeroDuration::new(Duration::from_secs(30)).unwrap(),
            ))
            .server();
    let (mut recv, _send) = WebSocket::from_upgraded(a, &[], conn).unwrap().split();
    // One poll, with the waker of this task: what is counted is the connection's.
    let mut first = pin!(first(&mut recv));
    let waits = poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx).is_pending()));
    assert!(waits.await);
    let with_timer = heap() - base - held;
    println!("split, with a keepalive: {with_timer} bytes");
    assert!(with_timer <= 1536, "{with_timer}");
}

async fn first(recv: &mut RecvHalf<DuplexStream>) -> Option<Message> {
    recv.recv().await?.ok()
}
