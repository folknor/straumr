//! How the asynchronous driver waits for other threads, without assuming any runtime: for
//! the [crew](super::crew) that does its blocking work, and for a timer thread that keeps
//! the pauses of a signer for the whole process.
//!
//! Both answer a task through a [`Promise`]. A waker is the executor's
//! code and what a job leaves behind is the caller's, so neither is touched with
//! a lock held, nor where its panic would take one of the threads along.
use super::crew::Place;
use super::failure::contain;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::task::{Poll, Waker};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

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
    /// Nobody waits any more.
    gone: bool,
    /// What the work takes up until its outcome is somebody else's.
    place: Option<Place>,
}

impl<T> Slot<T> {
    fn lock(&self) -> MutexGuard<'_, Held<T>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The duty to give a task its outcome. Dropped instead, it leaves the task
/// waiting for ever, so only the threads here have one, which stop for
/// nobody's panic.
pub(super) struct Promise<T>(Arc<Slot<T>>);

/// The task's side. Dropped, it gives up. An outcome that is there by then is its to drop.
pub(super) struct Awaited<T>(Arc<Slot<T>>);

pub(super) fn promise<T>(place: Option<Place>) -> (Promise<T>, Awaited<T>) {
    let slot = Arc::new(Slot(Mutex::new(Held {
        outcome: None,
        waker: None,
        gone: false,
        place,
    })));
    (Promise(Arc::clone(&slot)), Awaited(slot))
}

impl<T> Promise<T> {
    /// With what comes of `work`, a panic too. Nothing is begun that nobody waits for.
    pub(super) fn fulfil(self, work: impl FnOnce() -> T) {
        if self.0.lock().gone {
            return self.let_go(work);
        }
        self.keep(catch_unwind(AssertUnwindSafe(work)));
    }

    /// The task may go on inside the wake, as far as to its end. It has the outcome by then,
    /// and the place is free: it may be the next to need one.
    fn keep(self, outcome: Outcome<T>) {
        let waker = {
            let mut held = self.0.lock();
            if held.gone {
                drop(held);
                return self.let_go(outcome);
            }
            held.outcome = Some(outcome);
            drop(held.place.take());
            held.waker.take()
        };
        drop(self);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Drops what nobody waits for, and then only the place: that drop can hang as the work
    /// itself can.
    fn let_go<L>(self, left: L) {
        discard(left);
        let place = self.0.lock().place.take();
        drop(place);
    }
}

impl<T> Awaited<T> {
    /// A panic goes on here.
    pub(super) async fn wait(self) -> T {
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

impl<T> Drop for Awaited<T> {
    fn drop(&mut self) {
        let mut held = self.0.lock();
        held.gone = true;
        if let Some(place) = &mut held.place {
            place.abandon();
        }
        let left = (held.outcome.take(), held.waker.take());
        drop(held);
        let (outcome, waker) = left;
        discard(outcome);
        discard(waker);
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
            drop(straumr_diagnostics::NamedThread::new("timer").spawn(run_timers)?);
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
    let (pause, over) = promise(None);
    schedule(Instant::now() + length, pause)?;
    over.wait().await;
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use alloc::boxed::Box;
    use core::pin::{Pin, pin};
    use core::task::Context;
    use std::sync::mpsc;
    use std::task::Wake;
    use std::time::Duration;
    use straumr_test_support::{patience, watched};

    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }

    pub(in crate::stream) fn block_on<T>(future: impl Future<Output = T>) -> T {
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

    /// Its waker sends word, and does nothing else.
    pub(in crate::stream) struct Tells(pub(in crate::stream) mpsc::Sender<()>);
    impl Wake for Tells {
        fn wake(self: Arc<Self>) {
            self.0.send(()).unwrap();
        }
    }

    /// It panics when it is dropped, unless that is the end of another panic, and
    /// says that it was.
    pub(in crate::stream) struct Bomb(pub(in crate::stream) mpsc::Sender<()>);
    impl Drop for Bomb {
        fn drop(&mut self) {
            self.0.send(()).unwrap();
            if !std::thread::panicking() {
                panic!("dropped");
            }
        }
    }

    /// Its waker sends word and panics, with something that does so again.
    pub(in crate::stream) struct Panics(pub(in crate::stream) mpsc::Sender<()>);
    impl Wake for Panics {
        fn wake(self: Arc<Self>) {
            self.0.send(()).unwrap();
            std::panic::panic_any(Bomb(self.0.clone()));
        }
    }

    #[test]
    fn pause_lasts_at_least_its_length() {
        let start = Instant::now();
        block_on(pause(Duration::from_millis(5))).unwrap();
        assert!(start.elapsed() >= Duration::from_millis(5));
    }

    /// The one timer thread is everybody's.
    #[test]
    fn a_waker_that_panics_does_not_stop_the_timer() {
        watched(patience(), || {
            let (called, calls) = mpsc::channel();
            let waker = Arc::new(Panics(called)).into();
            let mut cx = Context::from_waker(&waker);
            let (paused, over) = promise(None);
            let mut over = pin!(over.wait());
            assert!(over.as_mut().poll(&mut cx).is_pending());
            schedule(Instant::now(), paused).unwrap();
            // The wake, and the end of its panic.
            calls.recv().unwrap();
            calls.recv().unwrap();
            block_on(pause(Duration::from_millis(1))).unwrap();
        });
    }

    /// Only the waker of the last poll is kept, and none once nobody waits, though the promise
    /// is still there.
    #[test]
    fn a_wait_keeps_one_waker_and_lets_go_of_it() {
        let (_kept, over) = promise::<()>(None);
        let mut wait: Pin<Box<dyn Future<Output = ()>>> = Box::pin(over.wait());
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
}
