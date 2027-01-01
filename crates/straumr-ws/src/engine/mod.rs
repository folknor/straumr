//! The sans-IO engine of an open connection: frames, messages, the closing handshake, timers
//! and the output queue.
//!
//! It is a crate in all but name. What is above it, the openings and the drivers, gets exactly
//! what a driver in another crate would: the modules are private, what they re-export here is
//! public, and nothing is visible to the rest of the crate alone. Textlints hold that, and that
//! nothing here names a layer above.

mod close;
mod conn;
mod error;
pub mod frame;
mod keepalive;
mod limits;
mod masks;
mod message;
mod options;
mod prepared;
mod refused;

pub use close::{CloseCode, CloseFrame, OwnedCloseFrame};
pub use conn::{
    Connection, Event, GiveUp, Outgoing, OutputLoss, Polled, Sender, State, TransportAction,
};
pub use error::WsError;
pub use keepalive::{Keepalive, Moment, Tick};
pub use limits::Limits;
pub use message::{Data, Message, MessageKind, Received, Stats};
pub use options::ConnectionOptions;
pub use prepared::{PreparationLimits, PreparedMessage};
pub use refused::{AdvanceError, InvalidControl, SendRefusal, ValueError};
