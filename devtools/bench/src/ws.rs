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

mod domain;
mod handshake;
mod idle;
mod messages;
mod peer;
mod rest;
mod shape;
mod wire;

use crate::common::{Args, Markers, Outcome, Report};

/// This family's subcommands.
pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Option<Outcome> {
    Some(match name {
        "ws-messages" => messages::run(args, report, markers),
        "ws-peer" => peer::run(args),
        "ws-handshake" => handshake::run(args, report, markers),
        "ws-opening-peer" => handshake::peer(args),
        "ws-blocking-idle" => {
            crate::network::own(report).and_then(|()| rest::run(args, report, markers))
        }
        "ws-blocking-peer" => rest::peer(args),
        "ws-idle" => {
            crate::network::own(report).and_then(|()| idle::run(name, args, report, markers))
        }
        "ws-client" => idle::run(name, args, report, markers),
        _ => return None,
    })
}
