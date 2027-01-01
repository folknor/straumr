//! How a test waits: for how long, for a condition, for a thread, for the tasks of its peers, for a
//! future to be woken, and on Tokio time that stands still. Also wakers and payloads that panic in
//! every way. It knows no other crate of the workspace, so the tests of all of them can use it.
//!
//! Use [eventually] for a condition whose probe always returns. [watched] can leave owned work
//! on another thread. For borrowed work, [guarded] interrupts before aborting and reports a
//! late return as a panic. [Progress] rearms after each phase and aborts a stalled isolated
//! process immediately. Only the interrupting guard must race disarm against escalation
//! and bound the lifetime of the interrupter itself.
#![forbid(unsafe_code)]

pub mod child;
mod guard;
pub mod hostile;
mod look;
mod patience;
#[cfg(feature = "tokio")]
pub mod paused;
#[cfg(feature = "tokio")]
mod supervised;
mod thread;
mod woken;
pub use guard::{Guard, Progress, guarded, panic_text};
#[cfg(feature = "tokio")]
pub use look::eventually_async;
pub use look::{LookDeadline, PAUSE, eventually, look_until, until};
pub use patience::patience;
#[cfg(feature = "tokio")]
pub use supervised::{Supervised, supervised, with_peers};
pub use thread::{Unfinished, end_of, joined, watched};
/// For [`join_woken!`] alone.
#[cfg(feature = "tokio")]
#[doc(hidden)]
pub use tokio::join as __join;
#[cfg(feature = "tokio")]
pub use woken::woken_within;
pub use woken::{WhenWoken, when_woken};

/// Generate the harness name and its exact child filter together.
#[macro_export]
macro_rules! isolated_test {
    ($name:ident, $work:path) => {
        $crate::isolated_test!($name, $work, $crate::patience());
    };
    ($name:ident, $work:path, $limit:expr) => {
        #[test]
        fn $name() {
            let full = concat!(module_path!(), "::", stringify!($name));
            $crate::child::isolated(full.split_once("::").unwrap().1, $limit, $work);
        }
    };
}
