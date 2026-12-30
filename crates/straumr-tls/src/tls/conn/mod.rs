//! The sans-I/O engines: one [`Engine`] over two record layers and four handshakes.

mod client;
mod client12;
mod common;
mod completion;
mod engine;
mod hello;
mod keys12;
mod opening;
pub(crate) mod peer;
mod record12;
mod record13;
mod records;
mod server;
mod server12;

pub(crate) use client::ClientConfig;
pub(crate) use client::{ClientConnection, SentHello};
pub(crate) use client12::ClientConfig12;
pub(crate) use client12::ClientConnection12;
pub(crate) use completion::Established;
pub(crate) use engine::{Engine, Observations, RecordLayer, Retry, Side};
pub(crate) use opening::{Opened, Opening, ServerOpening};
// The buffer hand-over behind `Connection::pop_into` and `recv_into`.
pub(crate) use records::drain_into;
pub(crate) use server::ServerConfig;
pub(crate) use server::ServerConnection;
pub(crate) use server12::ServerConfig12;
pub(crate) use server12::ServerConnection12;

#[cfg(test)]
fn fixture_groups(
    groups: &[crate::tls::codec::GroupCode],
) -> alloc::vec::Vec<crate::tls::NamedGroup> {
    groups
        .iter()
        .map(|&g| crate::tls::NamedGroup::from_wire(g).expect("implemented test group"))
        .collect()
}

#[cfg(test)]
fn host(name: &str) -> Option<crate::tls::ReferenceName> {
    let parsed = crate::tls::ReferenceName::parse(name).ok();
    assert!(parsed.is_some(), "invalid fixture name {name:?}");
    parsed
}

#[cfg(test)]
const LOOPBACK: &str = "loopback.example";

#[cfg(test)]
fn loopback() -> Option<crate::tls::ReferenceName> {
    host(LOOPBACK)
}

#[cfg(test)]
mod tests;
