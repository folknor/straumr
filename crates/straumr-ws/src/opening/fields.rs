//! Opening handshake vocabulary shared by both peers.

pub(crate) const ORIGIN: &str = "origin";
pub(crate) const UPGRADE: &str = "upgrade";
pub(crate) const CONNECTION: &str = "connection";
pub(crate) const WEBSOCKET: &str = "websocket";
pub(crate) const VERSION: &str = "13";
pub(crate) const PREFIX: &str = "sec-websocket-";
pub(crate) const KEY_FIELD: &str = "sec-websocket-key";
pub(crate) const VERSION_FIELD: &str = "sec-websocket-version";
pub(crate) const PROTOCOL_FIELD: &str = "sec-websocket-protocol";
pub(crate) const EXTENSIONS_FIELD: &str = "sec-websocket-extensions";
pub(crate) const ACCEPT_FIELD: &str = "sec-websocket-accept";

/// In the order of straumr-http-core.
pub(crate) fn switch(product: &'static str) -> [(&'static str, &'static str); 2] {
    [(CONNECTION, UPGRADE), (UPGRADE, product)]
}
