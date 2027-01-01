//! The peer and step of a connection failure.
use std::fmt;
use straumr_dial::socket::DialError;
/// Whom a dial was for. Through a proxy that is the origin only for a SOCKS proxy
/// that leaves the lookup of its name to this host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DialTarget {
    Origin,
    Proxy,
}

/// What a dial was doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DialStep {
    /// Finding the addresses of a name.
    Lookup,
    /// Connecting to one of them.
    Connect,
}

/// A step on the way to an open stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConnectStep {
    /// Finding out which routes there are, or going on to the next.
    Routes,
    Route(RouteStep),
    OriginTls,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RouteStep {
    Dial(DialTarget, DialStep),
    /// Loading the trust for an `https` proxy, or the handshake with it.
    ProxyTls,
    /// Waiting for a turn to send a password, or for a `LoginProvider`.
    Login,
    /// Asking the proxy for the tunnel, logins included as far as it is the proxy
    /// that is waited for.
    Handshake,
}
impl fmt::Display for RouteStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Dial(DialTarget::Origin, DialStep::Lookup) => "looking up the origin",
            Self::Dial(DialTarget::Origin, DialStep::Connect) => "connecting to the origin",
            Self::Dial(DialTarget::Proxy, DialStep::Lookup) => "looking up the proxy",
            Self::Dial(DialTarget::Proxy, DialStep::Connect) => "connecting to the proxy",
            Self::ProxyTls => "setting up TLS with the proxy",
            Self::Login => "preparing the login",
            Self::Handshake => "asking the proxy for the tunnel",
        })
    }
}

pub use crate::model::ProxyLimit as TimeLimit;

/// Why TLS to a proxy failed, by where the failure came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyTlsFault {
    /// The proxy could not be authenticated. Never falls through.
    Certificate,
    /// The socket under TLS failed or closed: the path to the proxy does
    /// not work, as when dialling it fails.
    Transport,
    /// Anything else: what the proxy sent, or the handshake machinery on
    /// this side. Never falls through.
    Handshake,
}

/// A completed dial failure. Expiry belongs to the attempt whose deadline
/// was passed. An implementation that gives up earlier failed locally.
#[derive(Debug)]
pub struct DialFailure(DialError);
impl DialFailure {
    pub(crate) fn new(source: DialError) -> Self {
        Self(match source {
            expired @ DialError::Expired(_) => DialError::Local(expired.into()),
            other => other,
        })
    }
    pub fn error(&self) -> &DialError {
        &self.0
    }
}
