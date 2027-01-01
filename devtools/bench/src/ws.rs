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

#[path = "generated/ws.rs"]
pub(crate) mod commands;
