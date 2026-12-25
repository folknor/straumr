//! The web servers under load and at rest: many connections, both versions of HTTP,
//! uploads and handlers that wait.

// It counts in /proc, and has abstract Unix sockets.
#[cfg(target_os = "linux")]
mod idle;
// It has CPUs of its own for each side, and a source address for each connection.
#[cfg(target_os = "linux")]
mod load;

use crate::common::{Args, Markers, Outcome, Report};

/// This family's subcommands.
pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Option<Outcome> {
    #[cfg(target_os = "linux")]
    if let Some(done) = idle::run(name, args, report, markers) {
        return Some(done);
    }
    #[cfg(target_os = "linux")]
    if let Some(done) = load::run(name, args, report, markers) {
        return Some(done);
    }
    let _ = (name, args, report, markers);
    None
}
