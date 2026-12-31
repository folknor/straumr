//! Protocol and connection evidence shared with diagnostics.
use straumr_base::ids::*;
use straumr_tls::model::TlsCause;

/// A version of HTTP that a client speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HttpProtocol {
    Http1,
    #[cfg(feature = "h2")]
    Http2,
}

/// Which operation on this host failed while dialing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SocketOperation {
    LookupAdmission,
    LookupWorker,
    Create,
    Nonblocking,
    NoDelay,
    Keepalive,
    Register,
    Wait,
    TakeError,
    Connect,
    PeerAddress,
    LocalAddress,
    SelfConnection,
}

/// An abortive close can fail independently of the original port choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketFailure {
    pub operation: SocketOperation,
    pub kind: std::io::ErrorKind,
    pub cleanup: Option<std::io::ErrorKind>,
}

/// The reportable cause of a failed connection, without foreign text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectFailure {
    /// This host failed, and what the system said, if it was that.
    Local(Option<std::io::ErrorKind>),
    Socket(SocketFailure),
    /// TLS with the origin of this connection, which is the server of the script if the connection
    /// is for [fetching one](ClientPurpose::PacScript).
    OriginTls(TlsCause),
    /// TLS with the proxy.
    ProxyTls(TlsCause),
    /// TLS with the server of a PAC script, which this connection needed to find its proxy. The one
    /// to that server has a number and a failure of its own.
    PacTls(TlsCause),
    /// The policy for TLS gave no session, and nothing was dialled.
    TlsSetup,
    /// The proxy failed in another way, or its settings did.
    Proxy,
    /// The name did not resolve, or the peer or the way to it refused the connection.
    Unreachable(std::io::ErrorKind),
    /// This host has no way to any of the addresses.
    NoRoute(std::io::ErrorKind),
    /// The system gave up waiting for an answer.
    Silent(std::io::ErrorKind),
    Timeout,
    /// The connection broke.
    Transport(Option<std::io::ErrorKind>),
    Invalid,
}
/// One address in one race. A rejected port and a later retry belong to the same attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressAttempt {
    pub connection: ClientConnection,
    pub race: RaceId,
    pub ordinal: AddressOrdinal,
}
straumr_base::positions!(
    /// One-based position in a race between addresses.
    AddressOrdinal: std::num::NonZeroUsize => usize
);
straumr_base::positions!(
    /// One-based port selection attempt for one address.
    PortAttempt: std::num::NonZeroUsize => usize
);
