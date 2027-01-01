//! The sans-I/O engines: one [`Engine`] over two record layers and four handshakes.

mod client;
mod client12;
mod completion;
mod engine;
mod hello;
mod input;
mod keys12;
mod opening;
pub(crate) mod peer;
mod record12;
mod record13;
mod records;
mod selection;
mod server;
mod server12;
mod setup;
pub(crate) mod sign;

use super::config::compile::CompiledClient;
pub(crate) use client::ClientConnection;

pub(crate) use client12::ClientConnection12;
pub(crate) use completion::Established;
pub(crate) use engine::{Engine, Observations, Side};
pub(crate) use opening::{Opened, Opening, Start, Started};
#[cfg(test)]
pub(crate) use record13::ConnectionCore;
// The buffer hand-over behind `Connection::pop_into` and `recv_into`.
pub(crate) use records::{CloseState, RecordLayer, Writer, drain_into};
pub(crate) use server::ServerConfig;
pub(crate) use server::ServerConnection;
pub(crate) use server12::ServerConfig12;
pub(crate) use server12::ServerConnection12;
