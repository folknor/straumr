//! Fixtures built on the shared time types and isolated machine trust.
#![forbid(unsafe_code)]

mod clock;
mod dates;
pub mod guide;
mod machine;
pub use clock::{HandClock, Mover, Readings, SleepMark, Wait};
pub use dates::{EXPIRED, FIXTURE, UnixValidity, VALID_FROM, VALID_UNTIL, recent_validity};
pub use machine::{TestMachine, bundle, on_test_machine, with_bundle};
#[cfg(unix)]
use straumr_test_wait::patience;

/// Keep a FIFO open and empty until its reader's deadline passes. Opening
/// for writing without blocking succeeds only once the reader has arrived.
#[cfg(unix)]
pub fn expire_fifo<T>(
    path: &std::path::Path,
    duration: std::time::Duration,
    work: impl FnOnce(&std::sync::Arc<HandClock>) -> T,
) -> T {
    use rustix::fs::{Mode, OFlags, open};
    let clock = HandClock::new();
    std::thread::scope(|scope| {
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let time = std::sync::Arc::clone(&clock);
        let timer = scope.spawn(move || {
            let writer =
                straumr_test_wait::look_until(straumr_test_wait::until(patience()), || {
                    open(
                        path,
                        OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .ok()
                });
            time.advance(duration);
            let _writer = writer.expect("the reader never opened the FIFO");
            assert!(
                // real-time: Guard a stalled FIFO reader independently of its manual clock.
                wait.recv_timeout(patience()).is_ok(),
                "the empty read did not expire"
            );
        });
        let answer = work(&clock);
        release.send(()).unwrap();
        timer.join().unwrap();
        answer
    })
}
