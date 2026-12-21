//! Connection state machines over the sans-I/O [`record13::ConnectionCore`].

use crate::tls::SupportedCipherSuite;
mod client;
mod client12;
mod common;
pub(crate) mod peer;
mod record12;
mod record13;
mod records;
mod resume;
mod server;
mod server12;

pub(crate) use client::ClientConfig;
// `Connection::ech_accepted` reads the client
// engine's ECH outcome from outside this module.
#[allow(unused_imports)]
pub(crate) use client::{
    ClientConnection, DEFAULT_SHARE_GROUPS, ReceivedSessionTicket, select_offered_groups,
};
pub(crate) use client12::ClientConfig12;
pub(crate) use client12::ClientConnection12;
pub(crate) use resume::client::{ResumptionSessionKind, StoredSession, StoredSession12};
// The buffer hand-over behind `Connection::pop_into` and `recv_into`.
pub(crate) use records::drain_into;
pub use server::ReplayWindow;
pub(crate) use server::ServerConfig;
pub(crate) use server::ServerConnection;
pub(crate) use server12::ServerConfig12;
pub(crate) use server12::ServerConnection12;

use crate::tls::codec::CipherSuite;
use alloc::vec::Vec;

use crate::tls::psk::PskKeyExchangeMode;

/// The selected identity and exchange mode always travel together.
#[derive(Clone)]
pub(crate) enum PskOutcome {
    None,
    Resumed {
        mode: PskKeyExchangeMode,
    },
    External {
        identity: Vec<u8>,
        mode: PskKeyExchangeMode,
    },
}

impl PskOutcome {
    pub(crate) fn selected(mode: PskKeyExchangeMode, identity: Option<Vec<u8>>) -> Self {
        match identity {
            Some(identity) => Self::External { identity, mode },
            None => Self::Resumed { mode },
        }
    }

    pub(crate) fn mode(&self) -> Option<PskKeyExchangeMode> {
        match self {
            Self::None => None,
            Self::Resumed { mode } | Self::External { mode, .. } => Some(*mode),
        }
    }

    pub(crate) fn identity(&self) -> Option<&[u8]> {
        match self {
            Self::External { identity, .. } => Some(identity),
            _ => None,
        }
    }

    pub(crate) fn resumed(&self) -> bool {
        matches!(self, Self::Resumed { .. })
    }
}

/// Applies an optional client cipher-suite restriction to an engine's
/// `supported` set (in that engine's preference order).
///
/// `None` returns the full `supported` set. `Some(list)` keeps only the suites
/// present in BOTH `list` and `supported`, ordered by `list` (the caller's
/// preference) - the curl `--ciphers` semantics.
///
/// Fail-closed: if the intersection is empty the restriction excludes
/// everything this engine could ever offer - `supported` already spans every
/// protocol version the engine is configured to negotiate, so an empty
/// intersection means no enabled version has anything left.
/// That surfaces as [`ConfigError::NoUsableCipherSuites`](crate::tls::ConfigError::NoUsableCipherSuites) instead of silently
/// widening the offer back to the full set: a typo'd suite ID must not
/// re-enable suites the caller deliberately disabled. A restriction that
/// matches only SOME of the engine's versions is fine - the unmatched
/// versions are simply never negotiated because none of their suites are
/// offered.
pub(crate) fn select_offered_suites(
    restriction: &Option<Vec<SupportedCipherSuite>>,
    supported: &[CipherSuite],
) -> Result<Vec<CipherSuite>, crate::tls::Error> {
    match restriction {
        None => Ok(supported.to_vec()),
        Some(list) => {
            let picked: Vec<CipherSuite> = list
                .iter()
                .map(|id| id.params().suite)
                .filter(|s| supported.contains(s))
                .collect();
            if picked.is_empty() {
                Err(crate::tls::Error::Config(
                    crate::tls::ConfigError::NoUsableCipherSuites,
                ))
            } else {
                Ok(picked)
            }
        }
    }
}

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
    let parsed = crate::tls::ReferenceName::parse(name);
    assert!(parsed.is_some(), "invalid fixture name {name:?}");
    parsed
}

#[cfg(test)]
fn loopback() -> Option<crate::tls::ReferenceName> {
    host("loopback.example")
}

#[cfg(test)]
mod tests;
