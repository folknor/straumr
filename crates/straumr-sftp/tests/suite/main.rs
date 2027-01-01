//! The tests of whole sessions. They are one binary, so that the compiler sees every use of
//! what they share in `common` and reports what nobody uses any more. A file of its own beside
//! this directory is for a test that needs a process to itself.
//!
//! What both drivers promise is tested on both: `hostile`, `upload_mode` and `delivery` against a
//! server that the test plays, `process` against a child. `on_blocking` and `on_tokio` have what
//! only one of them can do, `wire` the codec and the session without either,
//! `interop` the filesystem peer over pipes and `openssh` the SSH process.
//! `diagnostics` listens process-wide in an isolated child.

mod common;

mod delivery;
#[cfg(feature = "tokio")]
mod diagnostics;
mod hostile;
#[cfg(unix)]
mod interop;
mod on_blocking;
#[cfg(feature = "tokio")]
mod on_tokio;
#[cfg(unix)]
mod openssh;
#[cfg(unix)]
mod process;
mod upload_mode;
#[cfg(windows)]
mod windows_openssh;
mod wire;
