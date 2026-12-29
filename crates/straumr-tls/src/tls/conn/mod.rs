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

use crate::tls::codec::CipherSuite;

/// The cipher suite a server negotiates: `candidates` is everything it
/// accepts, in its own preference order, and `offered` the ClientHello's
/// `cipher_suites` in the client's order. By default the server's order
/// decides (the first candidate the client offered); with `client_order`
/// the client's does (the first offered suite that is a candidate), which
/// is OpenSSL's behaviour without `SSL_OP_CIPHER_SERVER_PREFERENCE`.
pub(crate) fn choose_suite<T: Copy>(
    candidates: &[T],
    suite_of: impl Fn(&T) -> CipherSuite,
    offered: &[CipherSuite],
    client_order: bool,
) -> Option<T> {
    if client_order {
        offered
            .iter()
            .find_map(|s| candidates.iter().copied().find(|c| suite_of(c) == *s))
    } else {
        candidates
            .iter()
            .copied()
            .find(|c| offered.contains(&suite_of(c)))
    }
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
