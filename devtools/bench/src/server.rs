//! The web servers under load and at rest: many connections, both versions of HTTP,
//! uploads and handlers that wait.

use crate::common::{Args, Markers, Outcome, Report};

/// This family's subcommands.
pub fn run(
    _name: &str,
    _args: &mut Args,
    _report: &mut Report,
    _markers: &Markers,
) -> Option<Outcome> {
    None
}
