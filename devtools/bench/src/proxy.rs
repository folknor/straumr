//! The proxy crate: connections through a proxy, settings and scripts.

use crate::common::{Args, Markers, Outcome, Report};
use straumr_proxy as _;

/// This family's subcommands.
pub fn run(
    _name: &str,
    _args: &mut Args,
    _report: &mut Report,
    _markers: &Markers,
) -> Option<Outcome> {
    None
}
