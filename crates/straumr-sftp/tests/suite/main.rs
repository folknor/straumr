//! The tests of whole sessions. They are one binary, so that the compiler sees every use of
//! what they share in `common` and reports what nobody uses any more. A file of its own beside
//! this directory is for a test that needs a process to itself.

mod common;

#[cfg(feature = "tokio")]
mod changes;
mod clock;
mod hostile;
#[cfg(unix)]
mod interop;
#[cfg(all(unix, feature = "tokio"))]
mod on_tokio;
#[cfg(unix)]
mod openssh;
#[cfg(unix)]
mod process;
mod upload_mode;
#[cfg(windows)]
mod windows_openssh;
mod wire;
