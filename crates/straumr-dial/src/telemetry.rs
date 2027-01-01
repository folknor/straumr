//! Lookup, socket, trust and TLS events for all users of a connector.
use crate::model::*;
use straumr_base::ids::*;
use straumr_diagnostics::{
    Level,
    Level::{Debug, Warn},
    Metadata as Meta,
};
use straumr_host::failure::SocketFailure;
impl ConnectFailure {
    /// Local resource and setup failures warn. TLS retains its own severity.
    pub const fn level(self) -> Level {
        self.diagnostic().0
    }

    /// As [`TlsFailure::judgement`](straumr_tls::model::TlsFailure::judgement).
    pub const fn judgement(self) -> Option<JudgementId> {
        self.diagnostic().1
    }

    pub(crate) const fn diagnostic(self) -> (Level, Option<JudgementId>) {
        match self {
            Self::OriginTls(cause) | Self::ProxyTls(cause) | Self::PacTls(cause) => {
                cause.diagnostic()
            }
            Self::Local(_) | Self::Socket(_) | Self::TlsSetup => (Level::Warn, None),
            Self::Invalid
            | Self::Timeout
            | Self::Transport(_)
            | Self::Proxy
            | Self::Unreachable(_)
            | Self::NoRoute(_)
            | Self::Silent(_) => (Level::Debug, None),
        }
    }
}
straumr_diagnostics::events! {Event {
    /// One rejected port, including the last if this address was given up.
    DialPortRejected {
        attempt: AddressAttempt,
        port_attempt: PortAttempt,
        failure: SocketFailure,
        retry: bool,
    } => Meta::client(Debug, attempt.connection),
    /// A dial has begun to try another address of its host, beside the first or after it.
    DialAlternateAddress {
        attempt: AddressAttempt,
        ipv6: bool,
        /// The delay expired while an earlier attempt was still pending.
        staggered: bool,
    } => Meta::client(Debug, attempt.connection),
    /// A host lookup has to wait, since as many as its [`DnsPool`](crate::socket::DnsPool) permits are under way.
    DialLookupQueued {
        connection: ClientConnection,
    } => Meta::client(Debug, connection),
    /// A dial, as for the HTTP client or a WebSocket, got a connection in time on which TLS with the
    /// origin is set up, directly or through a proxy. Once for each dial, and not again when the
    /// connection is used again. It need not come to a request: what is done with the connection
    /// after that can still fail, or nobody may want it any more. With TLS 1.3 the origin can still
    /// refuse the client's certificate.
    ///
    /// The server of a PAC script is the origin of the client that fetches it. The
    /// [purpose](ClientConnection::purpose) of the connection tells it from the origins of the
    /// application. TLS with a proxy on the way is told as
    /// `ProxyTlsEstablished`, and TLS that failed not here.
    DialTlsEstablished {
        connection: ClientConnection,
        handshake: straumr_tls::tls::Negotiated,
    } => Meta::client(Debug, connection); handshake,
    /// A load of the configured roots of a policy. Queueing is reported after settlement so a
    /// synchronous observer can use the same policy. No source paths are exposed.
    // Two facts that exclude neither each other nor a failure, so they are no states of one type.
    DialRootLoad {
        /// It waited for a place, among the loads of its group or those of the whole process.
        queued: bool,
        /// One before it failed, or was abandoned by whoever began it.
        retry: bool,
        failure: Option<straumr_base::IoCode>,
    } => Meta::new(Debug, None),
    /// A caller joined an unfinished trust load, possibly one abandoned by its leader.
    DialRootJoined { abandoned: bool, } => Meta::new(Debug,None),
    /// A caller found the waiting list of an unfinished trust load full, so its connection failed.
    /// The load goes on for those who wait.
    DialRootJoinRefused {
        kind: straumr_base::IoCode,
    } => Meta::new(Warn, None),
}}
