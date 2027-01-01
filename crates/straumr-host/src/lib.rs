#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]
// What everybody has is at the root: clocks, timers and threads. Each other role is a module. Of
// `failure`, `process` and `telemetry` a part is always there. What needs the system more is behind a feature.
#[cfg(feature = "tokio")]
mod clock;
#[cfg(feature = "dns")]
pub mod dns;
pub mod failure;
#[cfg(feature = "local-time")]
pub mod local_time;
mod locks;
pub mod process;
mod sleeper;
#[cfg(feature = "socket")]
pub mod socket;
#[cfg(feature = "stream")]
pub mod stream;
mod system;
pub mod telemetry;
mod thread;
mod timer;
mod tuning;

#[cfg(feature = "tokio")]
pub use clock::{TokioClock, TokioUnavailable};
pub use sleeper::{Alone, SleepOutcome, Sleeper, Watched};
pub use straumr_base::{OperatorError, WithCauses};
pub use system::{SystemClock, TimerUnavailable};
pub use thread::{NamedThread, ThreadHandle, ThreadRole};
pub use timer::{BlockingClock, SystemWake, Timer, TimerWait};
pub use tuning::SAMPLE;

#[cfg(all(feature = "observer", test))]
mod tests {
    use straumr_diagnostics::{Event, set_observer};
    /// There is one observer for the whole process. This is it for as long as the guard lives.
    pub(crate) fn observe(observer: fn(Event)) -> impl Drop {
        use std::sync::{Mutex, PoisonError};
        static TURN: Mutex<()> = Mutex::new(());
        static OBSERVER: Mutex<fn(Event)> = Mutex::new(|_| {});
        struct Turn(#[expect(dead_code, reason = "held")] std::sync::MutexGuard<'static, ()>);
        impl Drop for Turn {
            fn drop(&mut self) {
                *OBSERVER.lock().unwrap() = |_| {};
            }
        }
        // A test that failed with it is no reason for the next one to.
        let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        *OBSERVER.lock().unwrap() = observer;
        let _already = set_observer(|event| {
            let observer = *OBSERVER.lock().unwrap();
            observer(event.retain());
        });
        Turn(turn)
    }
}
