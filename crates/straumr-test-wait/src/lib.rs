//! How a test waits: for how long, for a condition, for a thread, for the tasks of its peers, for a
//! future to be woken, and on Tokio time that stands still. Also wakers and payloads that panic in
//! every way. It knows no other crate of the workspace, so the tests of all of them can use it. Those above `straumr-host` get it from `straumr-test-support`.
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
