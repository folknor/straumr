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
pub(crate) const SWITCH: [(&str, &str); 2] = [(CONNECTION, UPGRADE), (UPGRADE, WEBSOCKET)];

pub(crate) fn required(status: straumr_http_core::RefusalStatus) -> bool {
    status == straumr_http_core::RefusalStatus::UPGRADE_REQUIRED
}

pub(crate) fn refusal_fields(
    status: straumr_http_core::RefusalStatus,
) -> impl Iterator<Item = (&'static str, &'static str)> {
    SWITCH
        .into_iter()
        .chain([(VERSION_FIELD, VERSION)])
        .filter(move |_| required(status))
}
