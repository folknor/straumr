//! Threads that may not end.
//!
//! Nothing in a process can end a thread that is stuck. What is here bounds how long a test waits
//! for one, and leaves it behind if that is too long: the thread, and all that it holds, stay until
//! the process ends. A test whose work has to be ended for certain needs a process of its own for
//! it.

use std::{
    mem,
    panic::resume_unwind,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

/// The thread was not seen to end in time, and is left behind.
#[derive(Debug, PartialEq, Eq)]
pub struct Unfinished;

/// Wait for the end of a thread for so long, and no longer. That is after its thread-local values
/// were dropped, which can hang as its work can.
///
/// What a thread that is left behind returns later is never dropped, since that could hang or panic
/// where nobody expects it.
pub fn end_of<T: Send + 'static>(
    worker: JoinHandle<T>,
    limit: Duration,
) -> Result<thread::Result<T>, Unfinished> {
    joining(worker)(limit)
}

/// Start the joiner separately so it can be in place before a worker starts tearing down.
fn joining<T: Send + 'static>(
    worker: JoinHandle<T>,
) -> impl FnOnce(Duration) -> Result<thread::Result<T>, Unfinished> {
    let (told, end) = mpsc::channel();
    // Its own end cannot hang: it has no values but those of the standard library.
    let joiner = thread::spawn(move || {
        let _sent = told.send(worker.join());
    });
    // real-time: it is a guard against hanging.
    move |limit| match end.recv_timeout(limit) {
        Ok(ended) => {
            let _joined = joiner.join();
            Ok(ended)
        }
        Err(_) => {
            mem::forget(end);
            Err(Unfinished)
        }
    }
}

/// What a thread returns, which fails the test if it panicked or does not end in time.
#[track_caller]
pub fn joined<T: Send + 'static>(what: &str, limit: Duration, worker: JoinHandle<T>) -> T {
    match end_of(worker, limit) {
        Ok(ended) => ended.unwrap_or_else(|payload| resume_unwind(payload)),
        Err(Unfinished) => panic!("waited {limit:?} for the end of {what}"),
    }
}

/// Do the work on a thread of its own, which gets so much time for all of it, the drop of its
/// thread-local values included. A panic there is one here. See [`end_of`] for what becomes of a
/// thread that takes longer.
#[track_caller]
pub fn watched<T: Send + 'static>(limit: Duration, work: impl FnOnce() -> T + Send + 'static) -> T {
    watch(limit, work, end_of)
}

#[track_caller]
fn watch<T: Send + 'static>(
    limit: Duration,
    work: impl FnOnce() -> T + Send + 'static,
    wait: impl FnOnce(JoinHandle<T>, Duration) -> Result<thread::Result<T>, Unfinished>,
) -> T {
    /// Says that the work is over, also if it panics.
    struct Over(Arc<AtomicBool>);
    impl Drop for Over {
        fn drop(&mut self) {
            self.0.store(true, SeqCst);
        }
    }
    let over = Arc::new(AtomicBool::new(false));
    let says = Over(Arc::clone(&over));
    let worker = thread::spawn(move || {
        let _says = says;
        work()
    });
    match wait(worker, limit) {
        Ok(ended) => ended.unwrap_or_else(|payload| resume_unwind(payload)),
        Err(Unfinished) if over.load(SeqCst) => panic!(
            "waiting for test worker ({limit:?}): its work is over, and the end of its thread was not seen"
        ),
        Err(Unfinished) => panic!("waiting for test worker ({limit:?}): its work is not over"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patience;
    use std::{cell::RefCell, panic::panic_any};

    const SHORT: Duration = Duration::from_millis(50);

    use crate::panic_text;

    #[test]
    fn worker_returns_its_result() {
        assert_eq!(watched(patience(), || 42), 42);
    }

    #[test]
    #[should_panic(expected = "worker failed")]
    fn worker_propagates_the_original_panic() {
        watched(patience(), || panic!("worker failed"));
    }

    /// It is let go when the test ends, however that is.
    #[test]
    fn work_that_hangs_fails_the_test() {
        let (_release, gate) = mpsc::channel::<()>();
        let said = panic_text(|| {
            watched(SHORT, move || {
                let _released = gate.recv();
            });
        });
        assert!(said.ends_with("its work is not over"), "{said}");
    }

    /// Waits as it is dropped.
    struct Stuck {
        entered: mpsc::Sender<()>,
        gate: mpsc::Receiver<()>,
    }
    impl Drop for Stuck {
        fn drop(&mut self) {
            let _entered = self.entered.send(());
            let _released = self.gate.recv();
        }
    }
    thread_local! {
        static LAST: RefCell<Option<Stuck>> = const { RefCell::new(None) };
    }

    #[test]
    fn a_thread_that_hangs_behind_its_work_fails_the_test() {
        for panics in [false, true] {
            let (start, ready) = mpsc::channel();
            let (entered, dropping) = mpsc::channel();
            let (release, gate) = mpsc::channel();
            let said = panic_text(|| {
                watch(
                    SHORT,
                    move || {
                        ready.recv().unwrap();
                        LAST.set(Some(Stuck { entered, gate }));
                        if panics {
                            panic!("nobody hears of this");
                        }
                    },
                    |worker, limit| {
                        // Windows holds the loader lock during thread-local destruction.
                        // Start the joiner before that and release the destructor before
                        // reporting a panic, whose backtrace can need the same lock.
                        let wait = joining(worker);
                        start.send(()).unwrap();
                        // real-time: bound setup separately from the timeout under test.
                        let started = dropping.recv_timeout(patience());
                        let result = wait(limit);
                        drop(release);
                        started.unwrap();
                        result
                    },
                );
            });
            assert!(
                said.ends_with("the end of its thread was not seen"),
                "{said}"
            );
        }
    }

    /// Neither where the test unwinds nor later.
    #[test]
    fn a_result_that_comes_too_late_is_not_dropped() {
        struct Tells(mpsc::Sender<()>);
        impl Drop for Tells {
            fn drop(&mut self) {
                let _told = self.0.send(());
            }
        }
        for panics in [false, true] {
            let (release, gate) = mpsc::channel::<()>();
            let (tells, told) = mpsc::channel();
            let worker = thread::spawn(move || {
                let _released = gate.recv();
                if panics {
                    panic_any(Tells(tells));
                }
                Tells(tells)
            });
            assert_eq!(end_of(worker, SHORT).err(), Some(Unfinished));
            drop(release);
            // real-time: that nothing comes shows only by waiting, and proves less if it is late.
            let dropped = told.recv_timeout(SHORT);
            assert_eq!(dropped, Err(mpsc::RecvTimeoutError::Timeout));
        }
    }
}
