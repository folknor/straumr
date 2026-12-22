//! What the asynchronous driver needs from outside the executor, without
//! assuming any runtime: a process-wide timer thread for signer pauses, and
//! a per-handshake worker thread for blocking work (a verifier that waits on
//! disk or network, a signing device's readiness).
//!
//! Both threads answer a task through a [`Promise`]. A waker is the executor's
//! code and what a job leaves behind is the caller's, so neither is touched with
//! a lock held, nor where its panic would take one of the threads along.
use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::future::poll_fn;
use core::task::{Poll, Waker};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

/// Run what may panic where nobody waits for the panic. If a hook tells of it, it
/// has by the time it is stopped here.
pub(super) fn contain(work: impl FnOnce()) {
    if let Err(panic) = catch_unwind(AssertUnwindSafe(work))
        && let Err(again) = catch_unwind(AssertUnwindSafe(|| drop(panic)))
    {
        core::mem::forget(again);
    }
}

/// Drop something of somebody else's, perhaps in the middle of a panic, where a
/// second one would end the process.
fn discard<T>(spent: T) {
    contain(|| drop(spent));
}

/// What a thread has for a task, or a panic on its way there.
type Outcome<T> = std::thread::Result<T>;

struct Slot<T>(Mutex<Held<T>>);
struct Held<T> {
    outcome: Option<Outcome<T>>,
    /// Of the last poll.
    waker: Option<Waker>,
}

impl<T> Slot<T> {
    fn lock(&self) -> MutexGuard<'_, Held<T>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
impl<T> Drop for Slot<T> {
    fn drop(&mut self) {
        let held = self.0.get_mut().unwrap_or_else(PoisonError::into_inner);
        discard(held.outcome.take());
        discard(held.waker.take());
    }
}

/// The duty to give a task its outcome. Dropped instead, it leaves the task
/// waiting for ever, so only the two threads here have one, which stop for
/// nobody's panic. By itself it does not keep the waker of a task that gave up.
struct Promise<T>(Weak<Slot<T>>);

/// The task's side. Dropped, it gives up.
struct Awaited<T>(Arc<Slot<T>>);

fn promise<T>() -> (Promise<T>, Awaited<T>) {
    let slot = Arc::new(Slot(Mutex::new(Held {
        outcome: None,
        waker: None,
    })));
    (Promise(Arc::downgrade(&slot)), Awaited(slot))
}

impl<T> Promise<T> {
    /// The task may go on inside the wake, as far as to its end.
    fn keep(self, outcome: Outcome<T>) {
        let Some(slot) = self.0.upgrade() else {
            return discard(outcome);
        };
        let waker = {
            let mut held = slot.lock();
            held.outcome = Some(outcome);
            held.waker.take()
        };
        drop(slot);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl<T> Awaited<T> {
    /// A panic goes on here.
    async fn outcome(self) -> T {
        let outcome = poll_fn(|cx| {
            let mut waker = Some(cx.waker().clone());
            let mut held = self.0.lock();
            let outcome = held.outcome.take();
            if outcome.is_none() {
                core::mem::swap(&mut held.waker, &mut waker);
            }
            drop(held);
            // The one before, or this one if it is not needed.
            discard(waker);
            outcome.map_or(Poll::Pending, Poll::Ready)
        })
        .await;
        outcome.unwrap_or_else(|panic| resume_unwind(panic))
    }
}

/// Deadlines of tasks waiting out a signer pause, served by one thread for
/// the whole process: a pause costs an entry here, not a thread of its own.
struct Timers {
    due: Mutex<Vec<(Instant, Promise<()>)>>,
    changed: std::sync::Condvar,
}

static TIMERS: Timers = Timers {
    due: Mutex::new(Vec::new()),
    changed: std::sync::Condvar::new(),
};

/// The timer thread: wakes every task whose deadline has passed, then sleeps
/// until the next deadline or a new entry.
fn run_timers() {
    let mut due = TIMERS.due.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        let now = Instant::now();
        let (expired, waiting): (Vec<_>, Vec<_>) = due.drain(..).partition(|(at, _)| *at <= now);
        *due = waiting;
        if !expired.is_empty() {
            drop(due);
            // The tasks have nothing to do with each other but this thread,
            // which nobody would start again.
            for (_, pause) in expired {
                contain(|| pause.keep(Ok(())));
            }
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

/// Have the timer thread keep `pause` at `at`, or soon if that has passed.
fn schedule(at: Instant, pause: Promise<()>) -> io::Result<()> {
    static STARTED: Mutex<bool> = Mutex::new(false);
    {
        // A thread that could not be started now may start for the next pause.
        let mut started = STARTED.lock().unwrap_or_else(PoisonError::into_inner);
        if !*started {
            drop(
                std::thread::Builder::new()
                    .name("straumr-tls-timer".into())
                    .spawn(run_timers)?,
            );
            *started = true;
        }
    }
    TIMERS
        .due
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push((at, pause));
    TIMERS.changed.notify_one();
    Ok(())
}

/// Wait out `length` without a runtime timer, so the executor runs other
/// work meanwhile.
pub(super) async fn pause(length: core::time::Duration) -> io::Result<()> {
    let (pause, over) = promise();
    schedule(Instant::now() + length, pause)?;
    over.outcome().await;
    Ok(())
}

/// A thread for the blocking work of one handshake, fed one job at a time.
/// It ends when the handshake does and its sender is dropped, once the job
/// in hand returns. Needs no runtime, so it serves every executor alike.
///
/// Dropping it does not wait for the thread, which may be the one that drops it:
/// an executor can poll the handshake right inside a wake.
pub(super) struct Worker(std::sync::mpsc::Sender<Box<dyn FnOnce() + Send>>);

impl Worker {
    pub(super) fn new() -> io::Result<Self> {
        let (jobs, queue) = std::sync::mpsc::channel::<Box<dyn FnOnce() + Send>>();
        std::thread::Builder::new()
            .name("straumr-tls-worker".into())
            // A waker that panics may have queued the next job before it did.
            .spawn(move || queue.into_iter().for_each(contain))?;
        Ok(Worker(jobs))
    }

    /// Run `f` on the worker and wait for it without blocking the executor. If it
    /// panics, that goes on here, as if it had run in place.
    pub(super) async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> io::Result<T> {
        let (promise, done) = promise();
        self.0
            .send(Box::new(move || {
                promise.keep(catch_unwind(AssertUnwindSafe(f)));
            }))
            .map_err(|_| io::Error::other("TLS worker thread ended"))?;
        Ok(done.outcome().await)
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
        let alive = Arc::new(());
        let watch = Arc::downgrade(&alive);
        let result = self
            .run(move || {
                loop {
                    // The upgrade is a check only: nothing strong is held
                    // across the wait.
                    if watch.upgrade().is_none() {
                        return Ok(());
                    }
                    if readiness.wait_timeout(slice)? {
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
    use std::sync::mpsc;
    use std::task::Wake;
    use std::time::Duration;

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

    const LONG: Duration = Duration::from_secs(10);

    /// Runs `test` on a thread of its own, since what it looks for can be a wait
    /// without an end.
    fn in_time<T: Send + 'static>(test: impl FnOnce() -> T + Send + 'static) -> T {
        let (done, outcome) = mpsc::channel();
        std::thread::spawn(move || {
            let outcome = catch_unwind(AssertUnwindSafe(test));
            done.send(outcome.map_err(drop)).unwrap();
        });
        let outcome = outcome.recv_timeout(LONG).expect("it waits for ever");
        outcome.expect("it panicked")
    }

    /// An executor that polls its only task right inside `wake`.
    struct Inline(Mutex<Option<Task>>);
    type Task = core::pin::Pin<Box<dyn core::future::Future<Output = ()> + Send>>;
    impl Wake for Inline {
        fn wake(self: Arc<Self>) {
            let mut task = self.0.lock().unwrap();
            let waker = Arc::clone(&self).into();
            let polled = task
                .as_mut()
                .map(|task| task.as_mut().poll(&mut Context::from_waker(&waker)));
            if polled.is_some_and(|polled| polled.is_ready()) {
                *task = None;
            }
        }
    }

    /// The task goes on inside the wake, on the worker's own thread, and gives the
    /// worker another job there. In the end it lets go of it there as well.
    #[test]
    fn an_executor_that_polls_inside_wake_gets_its_outcomes() {
        in_time(|| {
            let (go, gate) = mpsc::channel::<()>();
            let (done, seen) = mpsc::channel();
            let task = async move {
                let here = || std::thread::current().id();
                let worker = Worker::new().unwrap();
                let first = worker.run(move || (gate.recv().unwrap(), here()).1);
                let first = first.await.unwrap();
                let inside = here();
                let second = worker.run(here).await.unwrap();
                let after = here();
                drop(worker);
                pause(Duration::from_millis(1)).await.unwrap();
                done.send([first, inside, second, after]).unwrap();
            };
            Arc::new(Inline(Mutex::new(Some(Box::pin(task))))).wake();
            go.send(()).unwrap();
            let threads = seen.recv().unwrap();
            assert_eq!(threads, [threads[0]; 4]);
        });
    }

    /// Its waker sends word, and does nothing else.
    struct Tells(mpsc::Sender<()>);
    impl Wake for Tells {
        fn wake(self: Arc<Self>) {
            self.0.send(()).unwrap();
        }
    }

    /// Whoever waits for a job that panics is woken and gets the panic, and the
    /// worker is there for the next one.
    #[test]
    fn the_panic_of_a_job_goes_on_where_it_is_awaited() {
        in_time(|| {
            let worker = Worker::new().unwrap();
            let (go, gate) = mpsc::channel::<()>();
            let (woken, wakes) = mpsc::channel();
            let waker = Arc::new(Tells(woken)).into();
            let mut cx = Context::from_waker(&waker);
            let mut run = pin!(worker.run(move || {
                gate.recv().unwrap();
                std::panic::panic_any("the job")
            }));
            assert!(run.as_mut().poll(&mut cx).is_pending());
            go.send(()).unwrap();
            wakes.recv().unwrap();
            let polled = catch_unwind(AssertUnwindSafe(|| run.as_mut().poll(&mut cx)));
            assert_eq!(polled.unwrap_err().downcast_ref(), Some(&"the job"));
            assert_eq!(block_on(worker.run(|| 1)).unwrap(), 1);
        });
    }

    /// It panics when it is dropped, unless that is the end of another panic, and
    /// says that it was.
    struct Bomb(mpsc::Sender<()>);
    impl Drop for Bomb {
        fn drop(&mut self) {
            self.0.send(()).unwrap();
            if !std::thread::panicking() {
                panic!("dropped");
            }
        }
    }

    /// Nobody claims the outcome, on whichever thread it then ends.
    #[test]
    fn an_abandoned_outcome_that_panics_harms_nobody() {
        in_time(|| {
            let worker = Worker::new().unwrap();
            let mut cx = Context::from_waker(Waker::noop());
            let (dropped, drops) = mpsc::channel();
            for late in [false, true] {
                let (go, gate) = mpsc::channel::<()>();
                let bomb = Bomb(dropped.clone());
                let mut run = Box::pin(worker.run(move || {
                    gate.recv().unwrap();
                    std::panic::panic_any(bomb)
                }));
                assert!(run.as_mut().poll(&mut cx).is_pending());
                if late {
                    drop(run);
                    go.send(()).unwrap();
                } else {
                    go.send(()).unwrap();
                    // Behind it in the queue, so its outcome is there.
                    block_on(worker.run(|| ())).unwrap();
                    drop(run);
                }
                drops.recv().unwrap();
            }
            assert_eq!(block_on(worker.run(|| 1)).unwrap(), 1);
        });
    }

    /// The one timer thread is everybody's.
    #[test]
    fn a_waker_that_panics_stops_neither_the_timer_nor_the_worker() {
        struct Panics(mpsc::Sender<()>);
        impl Wake for Panics {
            fn wake(self: Arc<Self>) {
                self.0.send(()).unwrap();
                std::panic::panic_any(Bomb(self.0.clone()));
            }
        }
        in_time(|| {
            let (called, calls) = mpsc::channel();
            let waker = Arc::new(Panics(called)).into();
            let mut cx = Context::from_waker(&waker);

            let (paused, over) = promise();
            let mut over = pin!(over.outcome());
            assert!(over.as_mut().poll(&mut cx).is_pending());
            schedule(Instant::now(), paused).unwrap();
            // The wake, and the end of its panic.
            calls.recv().unwrap();
            calls.recv().unwrap();
            block_on(pause(Duration::from_millis(1))).unwrap();

            let worker = Worker::new().unwrap();
            let (go, gate) = mpsc::channel::<()>();
            let mut run = pin!(worker.run(move || gate.recv().unwrap()));
            assert!(run.as_mut().poll(&mut cx).is_pending());
            go.send(()).unwrap();
            calls.recv().unwrap();
            calls.recv().unwrap();
            assert_eq!(block_on(worker.run(|| 1)).unwrap(), 1);
        });
    }

    /// Only the waker of the last poll is kept, and none once nobody waits.
    #[test]
    fn a_wait_keeps_one_waker_and_lets_go_of_it() {
        fn check(mut wait: core::pin::Pin<Box<dyn core::future::Future<Output = ()> + '_>>) {
            let tasks = [(); 2].map(|()| Arc::new(Unpark(std::thread::current())));
            for task in &tasks {
                let waker = Arc::clone(task).into();
                let polled = wait.as_mut().poll(&mut Context::from_waker(&waker));
                assert!(polled.is_pending());
            }
            assert_eq!(tasks.each_ref().map(Arc::strong_count), [1, 2]);
            drop(wait);
            assert_eq!(tasks.each_ref().map(Arc::strong_count), [1, 1]);
        }
        let (_never, over) = promise();
        check(Box::pin(over.outcome()));
        let worker = Worker::new().unwrap();
        let (go, gate) = mpsc::channel::<()>();
        let job = worker.run(move || gate.recv().unwrap_or_default());
        check(Box::pin(async { job.await.unwrap() }));
        drop(go);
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
