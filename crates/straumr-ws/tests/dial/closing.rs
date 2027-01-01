//! Both the direct route and each hop of a tunnel must hear close_notify.
use std::io::{Read, Write};
use straumr_dial::TlsPolicy;
use straumr_test_tls::ServerCertificate;
use straumr_tls::{
    TlsStream,
    tls::{ProtocolVersion, ServerConfig, ServerPolicy},
};

pub(super) const REFUSAL: &[u8] = b"HTTP/1.1 401 No\r\nContent-Length: 0\r\n\r\n";
pub(super) fn identity(version: ProtocolVersion) -> (ServerConfig, TlsPolicy) {
    let own = ServerCertificate::loopback(&["localhost"]);
    let config = ServerConfig::builder(ServerPolicy::public().versions(&[version]), own.identity());
    (config.build().unwrap(), TlsPolicy::with_trust(own.trust()))
}

/// Reads to the end. Whether that was announced.
pub(super) fn announced<S: Read + Write>(tls: &mut TlsStream<S>) -> bool {
    let rest = tls.read_to_end(&mut Vec::new());
    let announced = tls.connection().received_close_notify();
    assert_eq!(rest.is_ok(), announced, "{rest:?}");
    announced
}
