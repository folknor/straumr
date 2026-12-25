//! 10,000 server connections through the async driver, in one process over
//! in-memory streams: what each costs this crate while idle, and a broadcast
//! that reaches all of them. `examples/connections.rs` measures the same over
//! TCP, with a client process, where the system's share shows too.
//!
//! The allocator counts the whole process, so this is one test function.

#![cfg(feature = "tokio")]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use straumr_ws::{
    Connection, Keepalive, Message, PreparedMessage,
    tokio::{RecvHalf, WebSocket},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::broadcast,
};

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call forwards to the system allocator with the same layout
// and pointer; the counters never affect the result.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = CURRENT.fetch_add(layout.size(), Ordering::Relaxed);
        let _ = ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: the caller's contract for `alloc` is passed on unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let _ = CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: as for `alloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

const CONNECTIONS: usize = 10_000;

fn heap() -> usize {
    CURRENT.load(Ordering::Relaxed)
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

/// Lets every woken task run until it waits again: the time is paused, and goes on
/// only then.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(300)).await;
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
            update = updates.recv() => ws.send_prepared(&update.unwrap()).await.unwrap(),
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

#[tokio::test(start_paused = true)]
async fn test_ten_thousand_idle_connections() {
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
        let ws = WebSocket::from_upgraded(stream, &[], Connection::server());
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
    settle().await;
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
    let allocations = ALLOCATIONS.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let idle_allocations = ALLOCATIONS.load(Ordering::Relaxed) - allocations;
    assert!(idle_allocations < 10, "{idle_allocations} while idle");

    let update = PreparedMessage::text(r#"{"type":"entity","id":1}"#);
    let frame = update.as_bytes().to_vec();
    assert_eq!(send.send(update).unwrap(), CONNECTIONS);
    for peer in &mut peers {
        let mut got = vec![0; frame.len()];
        let _ = peer.read_exact(&mut got).await.unwrap();
        assert_eq!(got, frame);
    }
    settle().await;
    let after = (heap() - before) / CONNECTIONS;
    println!("after a broadcast: {after} bytes");
    assert!(after <= idle + 256, "{after} bytes after a broadcast");

    // Peers stuck in the middle of a frame header hold one small buffer each,
    // and the timer that will end them.
    for peer in &mut peers {
        peer.write_all(&HI[..5]).await.unwrap();
    }
    settle().await;
    let partial = (heap() - before) / CONNECTIONS;
    println!("with a partial frame: {partial} bytes");
    assert!(partial <= after + 4096 + 256, "{partial}");

    drop(peers);
    settle().await;
    assert_eq!(done.load(Ordering::SeqCst), CONNECTIONS);

    // The timer is there only with a keepalive, and the size of the halves.
    let base = heap();
    let (mut a, mut b) = duplex(64);
    warm(&mut a, &mut b).await;
    let held = heap() - base;
    let conn = Connection::server()
        .with_keepalive(Keepalive::new().with_ping_interval(
            straumr_ws::NonZeroDuration::new(Duration::from_secs(30)).unwrap(),
        ));
    let (mut recv, _send) = WebSocket::from_upgraded(a, &[], conn).split();
    drop(tokio::time::timeout(Duration::from_millis(1), first(&mut recv)).await);
    let with_timer = heap() - base - held;
    println!("split, with a keepalive: {with_timer} bytes");
    assert!(with_timer <= 1536, "{with_timer}");
}

async fn first(recv: &mut RecvHalf<DuplexStream>) -> Option<Message> {
    recv.recv().await?.ok()
}
