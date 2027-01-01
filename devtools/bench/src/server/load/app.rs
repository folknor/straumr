//! What the handlers of the benches are made of.

use super::stats::{Count, Gauge, Histogram};
use crate::common::Failure;
use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use straumr_server::web::{App, Concurrency};

/// What proves that the application did what was asked for, all of it counted by
/// the server's own handlers and layers.
#[derive(Default)]
pub struct Tally {
    pub handled: Count,
    pub layers: Count,
    /// Handlers that have a place under a limit.
    pub placed: Gauge,
}

/// `N` layers around every route, which do nothing but count and pass on.
pub fn layer(app: &mut App, layers: u64, sync: bool, tally: &Arc<Tally>) {
    for _ in 0..layers {
        let tally = Arc::clone(tally);
        if sync {
            app.routes.sync_layer(move |req, next| {
                tally.layers.add();
                next.run(req)
            });
        } else {
            app.routes.layer(move |req, next| {
                tally.layers.add();
                next.run(req)
            });
        }
    }
}

/// So many places, and a queue for whoever comes. With a time, as applications
/// have it, though nobody here waits that long.
pub fn places(parallel: u64, queue: u64) -> Result<Concurrency, Failure> {
    let timeout = Duration::from_secs(600);
    let (parallel, queue) = (super::size(parallel)?, super::size(queue)?);
    Ok(Concurrency::new(parallel).queue(queue, straumr_base::time::Timeout::After(timeout)))
}

/// Bytes to send that cost the server no copy of its own to make.
pub fn fill(size: usize) -> &'static [u8] {
    Vec::leak(vec![super::wire::FILL; size])
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Somebody else's answer that an async handler waits for, such as that of a
/// database: one thread that wakes each caller some time after it was asked.
/// The same for every server, unlike a runtime's own timer.
#[derive(Clone)]
pub struct Helper {
    asks: Sender<Ask>,
    /// How much later than asked for the wakes came.
    pub late: Arc<Mutex<Histogram>>,
}

struct Ask {
    at: Instant,
    bell: Arc<Bell>,
}

#[derive(Default)]
struct Bell {
    rung: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Bell {
    fn ring(&self) {
        self.rung.store(true, Ordering::Release);
        let waker = lock(&self.waker).take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
    fn poll(&self, cx: &Context<'_>) -> Poll<()> {
        if !self.rung.load(Ordering::Acquire) {
            *lock(&self.waker) = Some(cx.waker().clone());
            // It may have been rung before that was there.
            if !self.rung.load(Ordering::Acquire) {
                return Poll::Pending;
            }
        }
        Poll::Ready(())
    }
}

impl Helper {
    pub fn start(delay: Duration) -> Result<Self, Failure> {
        let (asks, asked) = mpsc::channel::<Ask>();
        let late: Arc<Mutex<Histogram>> = Arc::default();
        let told = Arc::clone(&late);
        std::thread::Builder::new()
            .name("helper".into())
            .spawn(move || {
                // Each is due the same time after it was taken out here, so the
                // first is always the next, whoever was held up on the way in.
                // What that cost it shows as lateness.
                let mut waiting: VecDeque<(Instant, Ask)> = VecDeque::new();
                loop {
                    let next = match waiting.front() {
                        None => asked.recv().map_err(RecvTimeoutError::from),
                        Some((due, _)) => {
                            asked.recv_timeout(due.saturating_duration_since(Instant::now()))
                        }
                    };
                    match next {
                        Ok(ask) => waiting.push_back((Instant::now() + delay, ask)),
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => return,
                    }
                    let now = Instant::now();
                    while waiting.front().is_some_and(|(due, _)| *due <= now) {
                        let Some((_, ask)) = waiting.pop_front() else {
                            break;
                        };
                        // First, so that whoever has its reply finds the wait
                        // of it counted.
                        lock(&told).record(ask.at.elapsed().saturating_sub(delay));
                        ask.bell.ring();
                    }
                }
            })
            .map_err(|e| format!("starting the helper: {e}"))?;
        Ok(Self { asks, late })
    }

    /// Asked at the first poll.
    pub fn wait(&self) -> impl Future<Output = ()> + Send + use<> {
        let asks = self.asks.clone();
        let mut bell: Option<Arc<Bell>> = None;
        std::future::poll_fn(move |cx| {
            if let Some(bell) = &bell {
                return bell.poll(cx);
            }
            let new = bell.insert(Arc::default());
            let polled = new.poll(cx);
            let ask = Ask {
                at: Instant::now(),
                bell: Arc::clone(new),
            };
            // The thread ends after the last of these.
            drop(asks.send(ask));
            polled
        })
    }

    /// Those of the warm-up are not of interest.
    pub fn forget(&self) {
        *lock(&self.late) = Histogram::default();
    }
    pub fn late(&self) -> Histogram {
        lock(&self.late).clone()
    }
}
