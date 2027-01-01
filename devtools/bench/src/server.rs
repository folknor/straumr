//! The web servers under load and at rest: many connections, both versions of HTTP,
//! uploads and handlers that wait.

// It counts in /proc, and has abstract Unix sockets.
#[cfg(target_os = "linux")]
pub(crate) mod idle;
// It has CPUs of its own for each side, and a source address for each connection.
#[cfg(target_os = "linux")]
pub(crate) mod load;

mod cancel;
#[path = "generated/server.rs"]
pub(crate) mod commands;
mod compress;
mod reply;
