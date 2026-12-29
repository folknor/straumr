//! The peer and step of a connection failure.
use super::*;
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
    Dial(DialTarget, DialStep),
    /// Loading the trust for an `https` proxy, or the handshake with it.
    ProxyTls,
    /// Waiting for a turn to send a password, or for a `LoginProvider`.
    Login,
    /// Asking the proxy for the tunnel, logins included as far as it is the proxy
    /// that is waited for.
    Handshake,
    /// The same as [`Self::ProxyTls`] for an `https` origin.
    OriginTls,
}
impl fmt::Display for ConnectStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Routes => "choosing a route",
            Self::Dial(DialTarget::Origin, DialStep::Lookup) => "looking up the origin",
            Self::Dial(DialTarget::Origin, DialStep::Connect) => "connecting to the origin",
            Self::Dial(DialTarget::Proxy, DialStep::Lookup) => "looking up the proxy",
            Self::Dial(DialTarget::Proxy, DialStep::Connect) => "connecting to the proxy",
            Self::ProxyTls => "setting up TLS with the proxy",
            Self::Login => "preparing the login",
            Self::Handshake => "asking the proxy for the tunnel",
            Self::OriginTls => "setting up TLS with the origin",
        })
    }
}

/// Whose time limit ended an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TimeLimit {
    /// [`ProxyConnector::with_timeout`](crate::ProxyConnector::with_timeout), also
    /// if both would have ended at once.
    Connector,
    /// An earlier deadline of whoever asked for the connection, such as an HTTP
    /// client.
    Caller,
}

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
