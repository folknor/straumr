//! Structured observations of server operations.
use crate::FailureCause;
use crate::model::*;
use straumr_base::ids::*;
use straumr_diagnostics::{
    EventSubject as Subject, Level,
    Level::{Debug, Error, Warn},
    Metadata as Meta,
};
const IDENTITY: Level = Warn;
impl Event {
    pub fn identity_enabled() -> bool {
        straumr_diagnostics::enabled_for(IDENTITY)
    }
}
impl FailureCause {
    fn metadata(self, connection: ServerConnection) -> Meta {
        let subject = connection.id.map(Subject::Connection);
        Meta::new(
            match self {
                #[cfg(feature = "tls")]
                Self::Tls(failure) => {
                    return Meta::new(failure.level(), subject).judged(failure.judgement());
                }
                Self::Invariant => Error,
                Self::Internal | Self::Application | Self::Socket(_) => Warn,
                #[cfg(feature = "h2")]
                Self::Http2(_) => Debug,
                #[cfg(feature = "web")]
                Self::Content => Debug,
                Self::Timeout
                | Self::Peer(_)
                | Self::Limit
                | Self::Cancelled(_)
                | Self::Transport => Debug,
            },
            subject,
        )
    }
}

straumr_diagnostics::events! {Event {
    /// This listener accepts nobody any more. The others go on, and the server
    /// ends with the last one.
    ///
    /// Events of a server have its number, which is unique in the process and counts from
    /// one. [`ServerListening`](Self::ServerListening) says what it listens on. `None` means no
    /// server of straumr's, as for a stream that the application has accepted itself.
    ServerAcceptFailed {
        server: Option<ServerId>,
        listener: ListenerId,
        kind: straumr_base::IoCode,
    } => Meta::new(Error, server.map(Subject::Server)),
    /// This listener could not accept, and tries again. Once per streak, whose end is
    /// [`ServerRecovered`](Self::ServerRecovered).
    ServerAcceptRetry {
        server: Option<ServerId>,
        listener: ListenerId,
        kind: straumr_base::IoCode,
    } => Meta::new(Warn, server.map(Subject::Server)),
    ServerAccepted {
        connection: ServerConnection,
    } => Meta::new(Debug, connection.id.map(Subject::Connection)),
    ServerDrained {
        report: DrainReport,
        server: Option<ServerId>,
    } => Meta::new(
        if report.survivors() == 0 { Debug } else { Warn },
        server.map(Subject::Server),
    ),
    /// The channel for the events of a server was full, so its reader has missed some. Told
    /// for the first one, and then each time that their number has doubled.
    ServerEventsDropped {
        server: Option<ServerId>,
        /// So many were lost for that reason, by this server, or by the one `EventSink` and its
        /// clones if there is no server.
        total: u64,
    } => Meta::new(Warn, server.map(Subject::Server)),
    ServerFailed {
        stream: Option<straumr_base::StreamId>,
        connection: ServerConnection,
        cause: FailureCause,
        phase: ServerPhase,
        kind: straumr_base::IoCode,
    } => cause.metadata(connection),
    /// This connection was told to make room for a peer that waits. There is one for each that
    /// was, however many were chosen at once.
    ServerEvicted {
        connection: ServerConnection,
    } => Meta::new(Debug, connection.id.map(Subject::Connection)),
    /// The certificate that a TLS acceptor was given to serve is out of its time, or will be soon.
    /// The clock of this host can be what is wrong. Told when the acceptor gets it or when a
    /// handshake begins, once for each `stage` for as long as the acceptor keeps it.
    ServerIdentityAges {
        generation: IdentityGeneration,
        stage: ServerIdentityStage,
        /// The first second at which it is valid.
        not_before: straumr_base::time::UnixSecond,
        /// The last one.
        not_after: straumr_base::time::UnixSecond,
    } => Meta::new(IDENTITY, Some(Subject::Identity(generation))),
    /// A server is ready to accept on this listener. There is one for each that it has.
    ServerListening {
        server: Option<ServerId>,
        listener: ListenerId,
        transport: ServerTransport,
        security: ServerSecurity,
    } => Meta::new(Debug, server.map(Subject::Server)),
    /// A panic interrupted the poller. The server retries with the same pending batch.
    ServerPollPanicked { server: Option<ServerId>, } => Meta::new(Error,server.map(Subject::Server)),
    /// The server's worker pool could not start a thread. Once per streak.
    ServerNoThread { server: Option<ServerId>, kind: straumr_base::IoCode, } => Meta::new(Warn,server.map(Subject::Server)),
    /// The system does not watch the socket of a parked connection. Once per streak: this is the
    /// connection that began it.
    ServerPollRegistrationFailed {
        connection: ServerConnection,
        kind: straumr_base::IoCode,
    } => Meta::new(Warn, connection.id.map(Subject::Connection)),
    /// The operating system failed to remove a socket watch.
    ServerPollRemovalFailed {
        connection: ServerConnection,
        kind: straumr_base::IoCode,
    } => Meta::new(Warn, connection.id.map(Subject::Connection)),
    /// A Unix socket bind or cleanup could not lock the path. Without the lock
    /// only a free name can be bound and cleanup skips removal. `WouldBlock` means that somebody
    /// has held it for too long, anything else that it cannot be had in this
    /// directory.
    ServerPathLockUnavailable {
        binding: BindingId,
        operation: PathOperation,
        kind: straumr_base::IoCode,
    } => Meta::new(Warn, Some(Subject::SocketBinding(binding))),
    /// The listener loop is ending.
    ServerPollWaitFatal {
        server: Option<ServerId>,
        kind: straumr_base::IoCode,
    } => Meta::new(Error, server.map(Subject::Server)),
    /// The wait will be retried. Once per streak, whose end is
    /// [`ServerRecovered`](Self::ServerRecovered).
    ServerPollWaitFailed {
        server: Option<ServerId>,
        waits_for: ServerWaitsFor,
        kind: straumr_base::IoCode,
    } => Meta::new(Warn, server.map(Subject::Server)),
    ServerLingerLimit {
        connection: ServerConnection,
    } => Meta::new(Debug, connection.id.map(Subject::Connection)),
    ServerPanicked {
        stream: Option<straumr_base::StreamId>,
        connection: ServerConnection,
        phase: ServerPhase,
    } => Meta::new(Error, connection.id.map(Subject::Connection)),
    /// What had failed has succeeded again. `from` says which streak of failures this ends.
    ServerRecovered {
        server: Option<ServerId>,
        from: ServerStreak,
        /// From the first failure to this success. It need not have been out of order for
        /// all of that: a listener has a success to show only once somebody connects.
        since_first_failure: std::time::Duration,
    } => Meta::new(Warn, server.map(Subject::Server)),
    #[cfg(feature = "web")]
    /// There was no room for a request, or a stream of HTTP/2, which was turned away for it.
    /// Told once for each. What the client got can be another answer.
    ServerRefused {
        stream: Option<straumr_base::StreamId>,
        connection: ServerConnection,
        cause: ServerRefusal,
    } => Meta::new(Debug, connection.id.map(Subject::Connection)),
    /// There was no place for this peer.
    ServerRejected {
        reason: AdmissionRejection,
        connection: ServerConnection,
        /// So many were turned away by this server, this one included.
        total: u64,
    } => Meta::new(Debug, connection.id.map(Subject::Connection)),
    #[cfg(all(feature = "web", feature = "tokio"))]
    /// A request took longer than `App::request_timeout` gives it. The connection is that on
    /// which the server got the request, also if a layer has put another request in its place.
    /// One that was made in the process has neither a server nor, mostly, a connection number.
    ServerRequestTimeout {
        stream: Option<straumr_base::StreamId>,
        connection: ServerConnection,
    } => Meta::new(
        Debug,
        connection
            .id
            .map(Subject::Connection)
            .or_else(|| connection.server.map(Subject::Server)),
    ),
    /// The file of a Unix socket is still there although its server has ended.
    ServerSocketCleanupFailed {
        binding: BindingId,
        kind: straumr_base::IoCode,
    } => Meta::new(Warn, Some(Subject::SocketBinding(binding))),
    ServerStopping {
        server: Option<ServerId>,
        kind: StopKind,
    } => Meta::new(
        if kind==StopKind::Forced { Warn } else { Debug },
        server.map(Subject::Server),
    ),
    /// A waiting handler has no wake descriptor and looks for the end of its client at an interval.
    /// Once per streak, whose end is [`ServerRecovered`](Self::ServerRecovered). The total counts
    /// every such wait.
    ServerHandlerSampling {
        server: Option<ServerId>,
        reason: HandlerWaitFailure,
        total: u64,
    } => Meta::new(Warn, server.map(Subject::Server)),
    ServerStubWaiting {
        server: Option<ServerId>,
        phase: StubPhase,
        active: u32,
    } => Meta::new(Warn, server.map(Subject::Server)),
    ServerStubFailed {
        connection: ServerConnection,
        phase: ServerPhase,
        cause: FailureCause,
        kind: straumr_base::IoCode,
    } => cause.metadata(connection),
    ServerStubUnmatched {
        connection: ServerConnection,
    } => Meta::new(Debug, connection.id.map(Subject::Connection)),
    /// The task of a connection has panicked outside of anything that is told as
    /// [`ServerPanicked`](Self::ServerPanicked).
    ServerTaskPanicked {
        connection: ServerConnection,
    } => Meta::new(Error, connection.id.map(Subject::Connection)),
    #[cfg(feature="tls")]
    /// A listener of a server has set up TLS with a client, within the time for the handshake and
    /// for the connection. Once for each such connection, before the server handles any request. It
    /// need not come to a request. A client certificate that was presented has passed the checks of
    /// the server by then.
    ///
    /// That includes the handshake of `Opening::accept_tls` in the hook of `tcp_with`, once the hook has
    /// returned what came of it, in time and for the same connection. One that
    /// failed or came too late has no such event. Neither has one that the application ran itself:
    /// with another stack, or with `Acceptor::accept` or `accept_async`, where
    /// `HandshakeInfo::negotiated` of `Info::handshake` gives the same.
    ServerTlsEstablished {
        connection: ServerConnection,
        handshake: straumr_tls::tls::Negotiated,
    } => Meta::new(Debug, connection.id.map(Subject::Connection)); handshake,
}}
