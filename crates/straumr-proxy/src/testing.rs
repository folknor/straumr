//! A server for tests that ends with the test.
use std::{
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const LIMIT: Duration = Duration::from_secs(10);

/// Serves one connection after another until it is dropped, which also waits
/// for its thread. A panic of the thread is one of the test.
pub(crate) struct Server {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    #[cfg(any(feature = "pac", target_os = "macos"))]
    pub(crate) fn new(serve: impl FnMut(TcpStream) + Send + 'static) -> Self {
        Self::on(TcpListener::bind("127.0.0.1:0").unwrap(), serve)
    }

    pub(crate) fn on(
        listener: TcpListener,
        mut serve: impl FnMut(TcpStream) + Send + 'static,
    ) -> Self {
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            for peer in listener.incoming() {
                if stopped.load(SeqCst) {
                    return;
                }
                let Ok(peer) = peer else { continue };
                // So that no peer holds the thread for good. It fails on macOS
                // for one that is gone already, which holds nothing.
                drop(peer.set_read_timeout(Some(LIMIT)));
                drop(peer.set_write_timeout(Some(LIMIT)));
                serve(peer);
            }
        });
        Self {
            address,
            stop,
            thread: Some(thread),
        }
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, SeqCst);
        // Wakes `accept`. Refused if the thread is gone already.
        drop(TcpStream::connect_timeout(&self.address, LIMIT));
        let ended = self.thread.take().map(JoinHandle::join);
        if let Some(Err(panic)) = ended
            && !thread::panicking()
        {
            std::panic::resume_unwind(panic);
        }
    }
}

/// Time that passes only when the test says so, and that wakes whoever waits
/// for it. It passes once.
#[cfg(any(unix, feature = "pac"))]
pub(crate) struct Manual {
    now: std::sync::Mutex<std::time::Instant>,
    /// Closed when the time has passed.
    passed: (async_channel::Sender<()>, async_channel::Receiver<()>),
}
#[cfg(any(unix, feature = "pac"))]
impl Manual {
    pub(crate) fn new() -> Self {
        Self {
            now: std::sync::Mutex::new(crate::tuning::monotonic_now()),
            passed: async_channel::bounded(1),
        }
    }
    pub(crate) fn pass(&self, time: std::time::Duration) {
        *self.now.lock().unwrap() += time;
        self.passed.0.close();
    }
}
#[cfg(any(unix, feature = "pac"))]
impl straumr_http::Clock for Manual {
    fn now(&self) -> std::time::Instant {
        *self.now.lock().unwrap()
    }
    fn sleep_until(&self, _: std::time::Instant) -> straumr_http::Sleep {
        let passed = self.passed.1.clone();
        Box::pin(async move {
            let _closed = passed.recv().await;
        })
    }
}
