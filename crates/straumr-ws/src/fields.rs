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

pub(crate) const SWITCH: [(&str, &[u8]); 2] = [
    (UPGRADE, WEBSOCKET.as_bytes()),
    (CONNECTION, UPGRADE.as_bytes()),
];

pub(crate) fn required(status: straumr_http_core::RefusalStatus) -> bool {
    status == straumr_http_core::RefusalStatus::UPGRADE_REQUIRED
}

pub(crate) fn refusal_fields(
    status: straumr_http_core::RefusalStatus,
) -> impl Iterator<Item = (&'static str, &'static str)> {
    SWITCH
        .into_iter()
        .rev()
        .map(|(name, value)| {
            (
                name,
                core::str::from_utf8(value).expect("ASCII upgrade pair"),
            )
        })
        .chain([(VERSION_FIELD, VERSION)])
        .filter(move |_| required(status))
}

/// The byte count is independent of any existing prefix in the destination.
pub(crate) struct Size(pub(crate) usize);
impl straumr_http_core::Output for Size {
    fn put(&mut self, bytes: &[u8]) {
        self.0 = self.0.saturating_add(bytes.len());
    }
}
