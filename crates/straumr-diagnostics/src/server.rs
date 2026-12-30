use crate::TlsFailure;

/// The connection that an event of a server is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerConnection {
    /// The server that has accepted it. Absent if the application did that itself.
    pub server: Option<crate::ServerId>,
    /// Unique in the process, whichever server it is. One that the application has accepted has
    /// the number that it was given there.
    pub id: Option<crate::ConnectionId>,
    /// The number of its listener, which the application can choose for each server.
    pub listener: crate::ListenerId,
}

/// What a server listens on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerTransport {
    Tcp {
        port: Result<u16, std::io::ErrorKind>,
    },
    Unix,
}

/// What a server puts between a listener and HTTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerSecurity {
    Plain,
    Tls,
    /// A hook of the application's opens each connection, by TLS or not.
    Hook,
}

/// What a server could not wait for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerWaitsFor {
    /// New connections. Nobody is accepted meanwhile.
    Listeners,
    /// The connections that are parked without a thread. Their input is not noticed
    /// meanwhile, but their times are.
    Connections,
}

/// What had failed, once or several times in a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerStreak {
    /// Accepting on this listener.
    Accept {
        listener: crate::ListenerId,
    },
    /// Waiting for these.
    Wait(ServerWaitsFor),
    Poller,
    Worker,
    Registration {
        listener: crate::ListenerId,
        kind: std::io::ErrorKind,
        failures: u64,
    },
    /// The waits of handlers for which there was no wake descriptor.
    HandlerWait,
}

/// Where a certificate is in its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerIdentityStage {
    /// It has yet to begin.
    NotYetValid,
    /// Less than a tenth of it is left.
    Ending,
    /// It is over.
    Expired,
}

/// The server's classification of a failure, without error payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerCause {
    Timeout,
    Malformed,
    Http2,
    Content,
    Limit,
    Cancelled,
    Transport,
    Tls(TlsFailure),
    Application,
    Internal,
    Invariant,
}

/// What a server had too little of for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerRefusal {
    /// As many workers run as the application allows.
    Workers,
    /// The system gave no thread for a worker.
    WorkerThread,
    /// A worker returned no result.
    WorkerLost,
    /// Every place under a concurrency limit is taken, and so is every place to wait.
    Places,
    /// No place under a concurrency limit was free in time.
    PlaceTimeout,
    /// The system gave no thread that would keep the time of such a wait.
    PlaceThread,
    /// The timer stopped while a request waited for a place.
    PlaceTimerStopped,
    /// The work on other requests of the same HTTP/2 connection.
    Streams,
}

/// The stage of a server connection when its diagnostic occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerPhase {
    Setup,
    Spawn,
    /// TLS only.
    Handshake,
    Head,
    Handler,
    Continue,
    Body,
    Completion,
    Response,
    Linger,
    Connection,
    /// A callback that took the connection over.
    Upgrade,
}

impl ServerPhase {
    /// A recall during setup, a head wait or cleanup abandons no application work.
    #[must_use]
    pub const fn waits(self) -> bool {
        match self {
            Self::Setup | Self::Handshake | Self::Head | Self::Linger => true,
            Self::Spawn
            | Self::Handler
            | Self::Continue
            | Self::Body
            | Self::Completion
            | Self::Response
            | Self::Connection
            | Self::Upgrade => false,
        }
    }
}

/// What a test fixture is waiting for during shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StubPhase {
    Drain,
    Join,
    Callbacks,
}

/// Why the blocking handler must sample its client until this wait ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandlerWaitFailure {
    Open(std::io::ErrorKind),
    Poll(std::io::ErrorKind),
    Descriptor,
    Drain(std::io::ErrorKind),
}

/// Why a newly accepted connection did not receive a place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdmissionRejection {
    QueueDisabled,
    QueueFull,
    AlreadyExpired,
    ExpiredInQueue,
    StoppedBeforeEntry,
    Shutdown,
    ListenersFailed,
    DriverDropped,
}

/// Which operation needed a lock on a Unix socket path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathOperation {
    Bind,
    Cleanup,
}

/// How the server finished draining its connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainReason {
    Clean,
    Expired,
    Forced,
}
