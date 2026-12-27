//! Real-time hang guards, independent of the deadlines under test.

use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::{OnceLock, mpsc},
    thread,
    time::{Duration, Instant},
};

/// Set STRAUMR_TEST_PATIENCE to a positive number of seconds before starting
/// the test binary. Longer guards for multi-step work can use a multiple.
pub fn patience() -> Duration {
    static LIMIT: OnceLock<Duration> = OnceLock::new();
    *LIMIT.get_or_init(|| match std::env::var("STRAUMR_TEST_PATIENCE") {
        Ok(value) => {
            let seconds = value
                .parse::<u32>()
                .expect("STRAUMR_TEST_PATIENCE in seconds");
            assert!(seconds > 0, "STRAUMR_TEST_PATIENCE must be positive");
            Duration::from_secs(u64::from(seconds))
        }
        Err(std::env::VarError::NotPresent) => Duration::from_secs(10),
        Err(error) => panic!("STRAUMR_TEST_PATIENCE: {error}"),
    })
}

/// Propagate a worker panic to the test. On timeout leave the stuck worker
/// behind so that joining it cannot hang the test.
#[track_caller]
pub fn watched<T: Send + 'static>(limit: Duration, work: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, wait) = mpsc::channel();
    let worker = thread::spawn(move || {
        let _sent = done.send(catch_unwind(AssertUnwindSafe(work)));
    });
    let result = wait
        // real-time: it is a guard against hanging.
        .recv_timeout(limit)
        .unwrap_or_else(|error| panic!("waiting for test worker ({limit:?}): {error}"));
    worker.join().unwrap();
    result.unwrap_or_else(|payload| resume_unwind(payload))
}

#[track_caller]
pub fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let limit = patience();
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < limit, "waited {limit:?} for {what}");
        // real-time: the pause between two looks. The condition is what is waited for.
        thread::sleep(Duration::from_millis(1));
    }
}

/// [`eventually`] on a runtime, whose other tasks go on meanwhile. The condition may poll
/// something once before it looks. It has to return each time, since the guard is asked only between
/// two looks. Not for a runtime whose time is paused, which this would move.
#[cfg(feature = "tokio")]
pub async fn eventually_async(what: &str, mut condition: impl AsyncFnMut() -> bool) {
    let limit = patience();
    let start = Instant::now();
    while !condition().await {
        assert!(start.elapsed() < limit, "waited {limit:?} for {what}");
        // real-time: the pause between two looks. The condition is what is waited for.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[test]
fn worker_returns_its_result() {
    assert_eq!(watched(patience(), || 42), 42);
}

#[test]
#[should_panic(expected = "worker failed")]
fn worker_propagates_the_original_panic() {
    watched(patience(), || panic!("worker failed"));
}

/// Keep borrowed work on this thread and interrupt it on timeout, for
/// example by shutting down the other end of a socket.
#[track_caller]
pub fn guarded(interrupt: impl FnOnce() + Send + 'static, work: impl FnOnce()) {
    let limit = patience();
    let (done, end) = mpsc::channel::<()>();
    let guard = thread::spawn(move || {
        // real-time: it is a guard against hanging.
        if end.recv_timeout(limit) == Err(mpsc::RecvTimeoutError::Timeout) {
            interrupt();
            panic!("test exceeded {limit:?}");
        }
    });
    work();
    drop(done);
    guard.join().unwrap();
}

#[test]
fn finished_work_disarms_the_guard() {
    let mut ran = false;
    guarded(|| panic!("unexpected interrupt"), || ran = true);
    assert!(ran);
}
