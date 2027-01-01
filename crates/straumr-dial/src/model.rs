//! Protocol and connection evidence shared with diagnostics.
use straumr_base::ids::*;
use straumr_tls::model::TlsCause;

use straumr_host::failure::SocketFailure;
/// The reportable cause of a failed connection, without foreign text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectFailure {
    /// This host failed, and what the system said, if it was that.
    Local(Option<straumr_base::IoCode>),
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
    Unreachable(straumr_base::IoCode),
    /// This host has no way to any of the addresses.
    NoRoute(straumr_base::IoCode),
    /// The system gave up waiting for an answer.
    Silent(straumr_base::IoCode),
    Timeout,
    /// The connection broke.
    Transport(Option<straumr_base::IoCode>),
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
