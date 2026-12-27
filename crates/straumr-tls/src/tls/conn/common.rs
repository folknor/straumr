//! SNI and ALPN, the same in both versions.
use crate::tls::codec::extension as ext;
use crate::tls::{Error, HandshakeMessage, ProtocolFault, ProtocolVersion};
use alloc::vec::Vec;

/// The `server_name` extension's host name for a connection to
/// `server_name`, or `None` when the ClientHello must omit the extension.
///
/// RFC 6066 §3: "Literal IPv4 and IPv6 addresses are not permitted in
/// HostName", so an IP-literal reference identity - still verified against
/// the certificate's iPAddress SAN entries - is never sent.
pub(crate) fn sni_host_name(server_name: Option<&crate::tls::ReferenceName>) -> Option<&str> {
    match server_name {
        Some(crate::tls::ReferenceName::Dns(name)) => Some(name.as_str()),
        Some(crate::tls::ReferenceName::Ip(_)) | None => None,
    }
}

/// Choose the server's preferred common protocol. The choice stays local
/// until the server can send its answer, including across a TLS 1.3 retry.
pub(super) fn select_alpn(
    offered: Option<&[Vec<u8>]>,
    protocols: &[Vec<u8>],
    version: ProtocolVersion,
) -> Result<Option<Vec<u8>>, Error> {
    let Some(offered) = offered else {
        return Ok(None);
    };
    if protocols.is_empty() {
        return Ok(None);
    }
    protocols
        .iter()
        // HTTP/2 restricts the suites and groups in TLS 1.2.
        .filter(|p| version == ProtocolVersion::TLSv1_3 || *p != crate::tls::config::H2)
        .find(|p| offered.contains(p))
        .cloned()
        .map(Some)
        .ok_or(Error::NoApplicationProtocol)
}

/// RFC 7301 section 3.1. A server that answers ALPN names exactly one
/// protocol from our offer. The answer is in `message`.
pub(super) fn check_alpn(
    body: &[u8],
    offered: &[Vec<u8>],
    message: HandshakeMessage,
) -> Result<Vec<u8>, Error> {
    let names = ext::parse_alpn(body, message)?;
    let [name] =
        <[Vec<u8>; 1]>::try_from(names).map_err(|_| ProtocolFault::ProtocolCount(message))?;
    if !offered.contains(&name) {
        return Err(ProtocolFault::UnofferedProtocol(message).into());
    }
    Ok(name)
}
