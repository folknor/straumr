//! WebSocket over loopback TCP or in memory.
//!
//! * `ws-messages` (`messages`): a fixed number of messages over one
//!   connection, by driver, side, direction and kind of message.
//! * `ws-handshake` (`handshake`): a fixed number of opening handshakes over one
//!   stream.
//! * `ws-blocking-idle` (`rest`): blocking connections with little or no
//!   traffic, over a fixed observation time.
//! * `ws-idle` (`idle`): the same for the Tokio server.
//! * `ws-peer` (`peer`), `ws-opening-peer`, `ws-blocking-peer` and `ws-client`:
//!   the other ends, each in a process of its own so that the sidecar's figures
//!   are those of the measured side; no benches.

mod handshake;
mod idle;
mod messages;
mod peer;
mod rest;
mod shape;
mod wire;

use crate::common::{Args, Markers, Outcome, Report};

#[path = "generated/ws.rs"]
mod commands;

/// This family's subcommands.
pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Option<Outcome> {
    commands::run(name, args, report, markers)
}
