//! Waits for a socket with nothing beside them that would wake the reactor.
//!
//! On Windows async-io can miss that a socket is waited for, see
//! `src/socket/reactor.rs`. This is a soak and no proof: it takes many rounds for
//! the two threads to meet. It has its own process, since any other test would
//! wake the reactor. Nothing here has a deadline, for its timer would do the same.
#![cfg(feature = "blocking")]
use futures_lite::{AsyncReadExt, AsyncWriteExt, future::block_on};
use std::{
    future::poll_fn,
    io::{Read, Write},
    net::TcpListener,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
        mpsc,
    },
    thread,
    time::Duration,
};
use straumr_http::{
    Cutoff, Driver,
    socket::{DialContext, DialOptions, DialWaitObserver},
};

const ROUNDS: usize = 1000;

/// Tells the peer once the operation waits, and polls it again only if it is woken.
/// Also says whether it had to wait.
async fn waited<T>(operation: impl Future<Output = T>, go: &mpsc::Sender<()>) -> (T, bool) {
    let mut operation = pin!(operation);
    let mut waited = false;
    let done = poll_fn(|cx| {
        let polled = operation.as_mut().poll(cx);
        if polled.is_pending() && !waited {
            waited = true;
            go.send(()).unwrap();
        }
        polled
    });
    let done = done.await;
    (done, waited)
}

#[test]
fn no_wait_for_a_socket_is_missed() {
    // Fails with the round that stalled. It says nothing of how long one may take.
    let round = Arc::new(AtomicUsize::new(0));
    let watched = Arc::clone(&round);
    thread::spawn(move || {
        let mut last = usize::MAX;
        loop {
            let now = watched.load(SeqCst);
            if now == last {
                eprintln!("round {} of {ROUNDS} has stalled", now / 3);
                eprintln!("in {}", ["the dial", "the read", "the write"][now % 3]);
                std::process::exit(1);
            }
            last = now;
            // real-time: the watchdog must run even if the reactor stalls.
            thread::sleep(Duration::from_secs(60));
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    // Said once the client waits for it.
    let (go, waited_for) = mpsc::channel::<()>();
    let peer = thread::spawn(move || {
        for _ in 0..ROUNDS {
            let mut socket = listener.accept().unwrap().0;
            waited_for.recv().unwrap();
            socket.write_all(b"x").unwrap();
            waited_for.recv().unwrap();
            // Until the client has hung up.
            let mut buf = vec![0; 1 << 16];
            while !matches!(socket.read(&mut buf), Ok(0) | Err(_)) {}
        }
    });
    let never = Cutoff::after(Driver::Blocking.clock(), Duration::MAX);
    let chunk = vec![0; 1 << 16];
    for i in 0..ROUNDS {
        block_on(async {
            round.store(3 * i, SeqCst);
            let list = vec![address];
            let mut socket = DialContext::new(DialOptions::default())
                .dial(list, Driver::Blocking, &never, &DialWaitObserver::default())
                .await
                .unwrap();

            round.store(3 * i + 1, SeqCst);
            let mut byte = [0];
            let (read, late) = waited(socket.read(&mut byte), &go).await;
            assert!(read.unwrap() == 1 && late);

            round.store(3 * i + 2, SeqCst);
            // Until there is no more room. Few rounds, for each fills the buffers.
            if i % 20 == 0 {
                loop {
                    let (written, late) = waited(socket.write(&chunk), &go).await;
                    assert!(written.unwrap() > 0);
                    if late {
                        break;
                    }
                }
            } else {
                go.send(()).unwrap();
            }
        });
    }
    peer.join().unwrap();
}
