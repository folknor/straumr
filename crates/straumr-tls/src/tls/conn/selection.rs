//! What an end picks from two lists, and what it takes for an answer from its own: suites and
//! protocols. Each handshake decides when, and with which fault.
use crate::tls::codec::extension::{self as ext, AlpnName};
use crate::tls::codec::{ClientHello, ServerHello};
use crate::tls::config::alpn::requires_http2_baseline;
use crate::tls::config::{AlpnList, AlpnOffer};
use crate::tls::crypto::{SuiteParams, SupportedCipherSuite};
use crate::tls::{Error, HandshakeMessage, ProtocolFault, ProtocolVersion, Role};

/// The suite for a client that said `hello`, by the `order` of either side. The local parameters
/// are kept, and the peer's code points only matched.
pub(super) fn choose_suite<V: Copy>(
    hello: &ClientHello,
    candidates: &[SuiteParams<V>],
    order: Role,
) -> Option<SuiteParams<V>> {
    match order {
        Role::Client => hello
            .cipher_suites
            .iter()
            .find_map(|s| candidates.iter().copied().find(|c| c.id.wire() == *s)),
        Role::Server => candidates
            .iter()
            .copied()
            .find(|c| hello.cipher_suites.contains(&c.id.wire())),
    }
}

/// The suite that a server names in `hello`, if it is one that we `offered`. Signalling values and
/// unknown suites never select parameters.
pub(super) fn selected_suite(
    hello: &ServerHello,
    offered: &[SupportedCipherSuite],
) -> Option<SuiteParams> {
    offered
        .iter()
        .find(|s| s.wire() == hello.cipher_suite)
        .map(|s| s.params())
}

/// Choose the server's preferred common protocol. The choice stays local
/// until the server can send its answer, including across a TLS 1.3 retry.
pub(super) fn select_alpn(
    offered: Option<&[AlpnName]>,
    protocols: &AlpnList,
    version: ProtocolVersion,
) -> Result<Option<AlpnName>, Error> {
    let Some(offered) = offered else {
        return Ok(None);
    };
    if protocols.as_slice().is_empty() {
        return Ok(None);
    }
    protocols
        .select(|p| !requires_http2_baseline(p, version) && offered.iter().any(|n| n.bytes() == p))
        .map(Some)
        .ok_or(Error::NoApplicationProtocol)
}

/// RFC 7301 section 3.1. A server that answers ALPN names exactly one
/// protocol from our offer. The answer is in `message`.
pub(super) fn check_alpn(
    body: &[u8],
    offered: &AlpnOffer,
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
