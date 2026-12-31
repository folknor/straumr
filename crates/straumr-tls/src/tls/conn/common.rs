//! The server configuration lifetime, SNI and ALPN in both versions.
use crate::tls::InternalFault;
use crate::tls::codec::extension as ext;
use crate::tls::config::AlpnName;
use crate::tls::{Error, HandshakeMessage, ProtocolFault, ProtocolVersion};
use alloc::sync::Arc;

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
    offered: Option<&[AlpnName]>,
    protocols: &crate::tls::config::AlpnList,
    version: ProtocolVersion,
) -> Result<Option<AlpnName>, Error> {
    let Some(offered) = offered else {
        return Ok(None);
    };
    if protocols.as_slice().is_empty() {
        return Ok(None);
    }
    protocols
        .select(|p| {
            !AlpnName::requires_http2_baseline(p, version) && offered.iter().any(|n| n.bytes() == p)
        })
        .map(Some)
        .ok_or(Error::NoApplicationProtocol)
}

/// RFC 7301 section 3.1. A server that answers ALPN names exactly one
/// protocol from our offer. The answer is in `message`.
pub(super) fn check_alpn(
    body: &[u8],
    offered: &crate::tls::config::AlpnOffer,
    message: HandshakeMessage,
) -> Result<AlpnName, Error> {
    let names = ext::parse_alpn(body, message)?;
    let [name] =
        <[AlpnName; 1]>::try_from(names).map_err(|_| ProtocolFault::ProtocolCount(message))?;
    if !offered.contains(&name) {
        return Err(ProtocolFault::UnofferedProtocol(message).into());
    }
    Ok(name)
}

/// The server needs the identity only during the handshake. Do not run
/// a caller's destructor while committing the Finished transition. The RNG
/// is owned separately by the engine, and the signer by Connection.
pub(super) enum ServerSetup<C> {
    Handshake(Arc<C>),
    Established {
        _clock: Arc<dyn crate::tls::WallClock>,
        _verifier: Option<Arc<dyn crate::tls::CertificateVerifier>>,
        _log: Option<Arc<dyn crate::tls::KeyLog>>,
    },
}
impl<C> ServerSetup<C> {
    pub(super) fn active(&self) -> Result<&Arc<C>, Error> {
        match self {
            Self::Handshake(config) => Ok(config),
            Self::Established { .. } => Err(Error::Internal(InternalFault::HandshakeState)),
        }
    }
    pub(super) fn finish(
        &mut self,
        shared: fn(&C) -> &crate::tls::opts::ServerCommon,
    ) -> Result<(), Error> {
        let common = shared(self.active()?);
        *self = Self::Established {
            _clock: std::sync::Arc::clone(&common.clock),
            _verifier: common
                .client_auth
                .as_ref()
                .and_then(|auth| auth.anchored.verifier.clone()),
            _log: common.key_log.clone(),
        };
        Ok(())
    }
}
