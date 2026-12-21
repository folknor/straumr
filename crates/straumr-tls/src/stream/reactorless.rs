//! What the asynchronous driver needs from outside the executor, without
//! assuming any runtime: a process-wide timer thread for signer pauses, and
//! a per-handshake worker thread for blocking work (a verifier that waits on
//! disk or network, a signing device's readiness).
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::task::Poll;
use std::io::{self, ErrorKind};

/// Deadlines of tasks waiting out a signer pause, served by one thread for
/// the whole process: a pause costs an entry here, not a thread of its own.
struct Timers {
    due: std::sync::Mutex<Vec<(std::time::Instant, core::task::Waker)>>,
    changed: std::sync::Condvar,
}

static TIMERS: Timers = Timers {
    due: std::sync::Mutex::new(Vec::new()),
    changed: std::sync::Condvar::new(),
};

/// The timer thread: wakes every task whose deadline has passed, then sleeps
/// until the next deadline or a new entry.
fn run_timers() {
    use std::sync::PoisonError;
    let mut due = TIMERS.due.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        let now = std::time::Instant::now();
        let (expired, waiting): (Vec<_>, Vec<_>) = due.drain(..).partition(|(at, _)| *at <= now);
        *due = waiting;
        if !expired.is_empty() {
            // Wake outside the lock: a waker may poll the task right away.
            drop(due);
            expired.into_iter().for_each(|(_, waker)| waker.wake());
            due = TIMERS.due.lock().unwrap_or_else(PoisonError::into_inner);
            continue;
        }
        due = match due.iter().map(|(at, _)| *at).min() {
            Some(next) => {
                TIMERS
                    .changed
                    .wait_timeout(due, next - now)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0
            }
            None => TIMERS
                .changed
                .wait(due)
                .unwrap_or_else(PoisonError::into_inner),
        };
    }
}

/// Wait out `length` without a runtime timer, so the executor runs other
/// work meanwhile.
pub(super) async fn pause(length: core::time::Duration) -> io::Result<()> {
    static STARTED: std::sync::OnceLock<Result<(), ErrorKind>> = std::sync::OnceLock::new();
    STARTED
        .get_or_init(|| {
            std::thread::Builder::new()
                .name("straumr-tls-timer".into())
                .spawn(run_timers)
                .map(drop)
                .map_err(|e| e.kind())
        })
        .map_err(io::Error::from)?;
    let at = std::time::Instant::now() + length;
    poll_fn(|cx| {
        if std::time::Instant::now() >= at {
            return Poll::Ready(Ok(()));
        }
        TIMERS
            .due
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((at, cx.waker().clone()));
        TIMERS.changed.notify_one();
        Poll::Pending
    })
    .await
}

/// A thread for the blocking work of one handshake, fed one job at a time.
/// It ends when the handshake does and its sender is dropped, once the job
/// in hand returns. Needs no runtime, so it serves every executor alike.
pub(super) struct Worker(std::sync::mpsc::Sender<Box<dyn FnOnce() + Send>>);

impl Worker {
    pub(super) fn new() -> io::Result<Self> {
        let (jobs, queue) = std::sync::mpsc::channel::<Box<dyn FnOnce() + Send>>();
        std::thread::Builder::new()
            .name("straumr-tls-worker".into())
            .spawn(move || queue.into_iter().for_each(|job| job()))?;
        Ok(Worker(jobs))
    }

    /// Run `f` on the worker and wait for it without blocking the executor.
    pub(super) async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> io::Result<T> {
        use std::sync::{Arc, Mutex};
        type Slot<T> = Mutex<(Option<T>, Option<core::task::Waker>)>;
        let slot: Arc<Slot<T>> = Arc::new(Mutex::new((None, None)));
        let done = std::sync::Arc::<_>::clone(&slot);
        self.0
            .send(Box::new(move || {
                let value = f();
                let mut slot = done
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                slot.0 = Some(value);
                if let Some(waker) = slot.1.take() {
                    waker.wake();
                }
            }))
            .map_err(|_| io::Error::other("TLS worker thread ended"))?;
        Ok(poll_fn(|cx| {
            let mut slot = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match slot.0.take() {
                Some(value) => Poll::Ready(value),
                None => {
                    slot.1 = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await)
    }

    /// Wait on the worker until `readiness` is ready, without blocking the
    /// executor. The worker polls in slices of `slice` and gives up between
    /// two of them once this future is gone, so a dropped or cancelled
    /// handshake frees the thread and its copy of the descriptor within one
    /// slice (scheduling aside).
    pub(super) async fn wait_ready(
        &self,
        readiness: crate::tls::Readiness,
        slice: core::time::Duration,
    ) -> io::Result<()> {
        let alive = alloc::sync::Arc::new(());
        let watch = alloc::sync::Arc::downgrade(&alive);
        let result = self
            .run(move || {
                loop {
                    // The upgrade is a check only: nothing strong is held
                    // across the wait.
                    if watch.upgrade().is_none() {
                        return Ok(());
                    }
                    if readiness.wait_timeout(Some(slice))? {
                        return Ok(());
                    }
                }
            })
            .await;
        drop(alive);
        result?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::pin::pin;
    use core::task::Context;
    use std::sync::Arc;
    use std::task::Wake;
    use std::time::{Duration, Instant};

    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }

    fn block_on<T>(future: impl core::future::Future<Output = T>) -> T {
        let waker = Arc::new(Unpark(std::thread::current())).into();
        let mut cx = Context::from_waker(&waker);
        let mut future = pin!(future);
        loop {
            if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
                return value;
            }
            std::thread::park_timeout(Duration::from_secs(1));
        }
    }

    #[test]
    fn pause_lasts_at_least_its_length() {
        let start = Instant::now();
        block_on(pause(Duration::from_millis(5))).unwrap();
        assert!(start.elapsed() >= Duration::from_millis(5));
    }

    #[test]
    fn worker_runs_jobs_in_turn() {
        let worker = Worker::new().unwrap();
        assert_eq!(block_on(worker.run(|| 1 + 1)).unwrap(), 2);
        assert_eq!(block_on(worker.run(|| "again")).unwrap(), "again");
    }

    #[cfg(unix)]
    #[test]
    fn wait_ready_returns_once_the_descriptor_is_readable() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        let (device, mut peer) = UnixStream::pair().unwrap();
        let readiness = crate::tls::Readiness::new(device.into());
        let worker = Worker::new().unwrap();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(5));
            peer.write_all(b"x").unwrap();
            peer
        });
        block_on(worker.wait_ready(readiness, Duration::from_millis(50))).unwrap();
        drop(writer.join().unwrap());
    }

    /// A cancelled wait lets go of its descriptor: the peer sees EOF once
    /// the worker's slice ends, though the device never became ready.
    #[cfg(unix)]
    #[test]
    fn cancelled_wait_releases_the_descriptor() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        let (device, mut peer) = UnixStream::pair().unwrap();
        let readiness = crate::tls::Readiness::new(device.into());
        let worker = Worker::new().unwrap();
        {
            let waker = Arc::new(Unpark(std::thread::current())).into();
            let mut cx = Context::from_waker(&waker);
            let mut wait = pin!(worker.wait_ready(readiness, Duration::from_millis(10)));
            assert!(wait.as_mut().poll(&mut cx).is_pending());
        }
        drop(worker);
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut byte = [0; 1];
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
    }
}
