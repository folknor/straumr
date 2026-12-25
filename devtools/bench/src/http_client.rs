//! The HTTP client beyond one small request at a time: large bodies, concurrent
//! callers, and connections that come and go.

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
