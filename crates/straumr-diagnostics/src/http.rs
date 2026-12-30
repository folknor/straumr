use crate::{Level, TlsCause};

/// The content coding that a client was undoing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpCoding {
    Gzip,
    Brotli,
    Zstd,
}

/// Why content could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpDecodeRejection {
    /// It breaks the rules of its coding.
    Corrupt,
    /// The message is complete and its content is not.
    EndsEarly,
    /// Something follows the end of the content.
    TrailingData,
    /// It needs a dictionary, which the client does not have.
    DictionaryRequired,
    /// It needs a larger window than the client allows.
    Window,
}

/// A version of HTTP that a client speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HttpProtocol {
    Http1,
    Http2,
}

/// How a client connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpConnectionEnd {
    /// It took no more requests for this reason, and then ended without a failure of its own.
    /// Requests on it can have failed.
    Retired(HttpRetirement),
    Failed {
        /// Why it took no more requests before that. `None` if it was the failure that ended
        /// this too.
        earlier: Option<HttpRetirement>,
        failure: HttpFailure,
    },
}

/// What first kept a client connection from taking more requests, other than its failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpRetirement {
    ReuseDisabled,
    Http1Reset,
    Http1NonPersistent,
    GoAway,
    /// Every HTTP/2 stream identifier has been used.
    StreamsExhausted,
    /// The client had to reset too many HTTP/2 streams for faults of the server, for the
    /// responses that were completed.
    ResetsSpent,
    /// For too long the output had no room for another HTTP/2 request. The server can have taken
    /// some of it meanwhile.
    OutputStalled,
    IdleTimeout,
    /// It was idle beyond the number of connections that its origin keeps, for longer than a burst
    /// of requests is waited for.
    IdleLimit,
    EvictedForHost,
    EvictedForClient,
    /// The pool may have no more origins.
    EvictedForOriginLimit,
    /// The pool that had it is gone, with the client or with the origin.
    PoolClosed,
    /// It never came into the pool: its request was given up as it was handed over.
    AdmissionAbandoned,
    PeerClosed,
}

/// How far a dial had got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpDialStage {
    /// Waiting for its place in the pool.
    Pool,
    /// Looking up the host that is dialled.
    Resolve,
    /// Opening a connection to one of its addresses.
    Dial,
    /// TLS with the origin.
    Tls,
    /// In what a connector does besides, such as speaking to a proxy.
    Connector,
}

/// The limit of an HTTP client that something was over. The names are those of `LimitKind` in
/// straumr-http, which says what sets each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpLimit {
    UrlBytes,
    RequestFields,
    RequestFieldBytes,
    HeaderMap,
    InterimResponses,
    ResponseHeadBytes,
    ResponseFields,
    ResponseLine,
    /// The decoded HTTP/2 field list.
    ResponseHeaderList,
    /// The encoded HTTP/2 field block. This ends the connection.
    ResponseHeaderBlock,
    /// `CONTINUATION` frames in one HTTP/2 field block.
    H2Continuations,
    /// HTTP/2 frames that carry no message, for the work done.
    H2ControlFrames,
    /// Answers to HTTP/2 frames of the server that it does not take from the output.
    H2UnreadAnswers,
    WireBody,
    DecoderWindow,
    DecodedBody,
    BufferedBody,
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

/// What ended a client connection that failed, or a request on one. A limit, a truncated message
/// and the total timeout are said to be that whatever else was found with them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpFailure {
    /// A limit of the client was reached.
    Limit(HttpLimit),
    /// This host failed, and what the system said, if it was that.
    Local(Option<std::io::ErrorKind>),
    Socket(SocketFailure),
    /// The OS refused to start the blocking connection worker.
    WorkerRefused(Option<std::io::ErrorKind>),
    /// The runtime dropped a connection task without completing it.
    TaskCancelled,
    /// A connection task unwound. No panic payload is included.
    TaskPanicked,
    /// TLS with the origin of this connection, which is the server of the script if the connection
    /// is for [fetching one](crate::ClientPurpose::PacScript).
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
    /// An HTTP/2 ping got no answer in time.
    PingTimeout,
    /// The connection broke.
    Transport(Option<std::io::ErrorKind>),
    /// The peer broke the rules of HTTP.
    Protocol,
    /// The connection ended before a message did.
    Truncated,
    Reset,
    GoAway,
    /// Something of a single request or its body.
    Request,
}

impl HttpFailure {
    /// Local resource and setup failures warn. TLS retains its own severity.
    pub const fn level(self) -> Level {
        self.diagnostic().0
    }

    /// As [`TlsFailure::judgement`](crate::TlsFailure::judgement).
    pub const fn judgement(self) -> Option<crate::JudgementId> {
        self.diagnostic().1
    }

    pub(crate) const fn diagnostic(self) -> (Level, Option<crate::JudgementId>) {
        match self {
            Self::OriginTls(cause) | Self::ProxyTls(cause) | Self::PacTls(cause) => {
                cause.diagnostic()
            }
            Self::TaskPanicked => (Level::Error, None),
            Self::TaskCancelled => (Level::Debug, None),
            Self::Local(_) | Self::Socket(_) | Self::WorkerRefused(_) | Self::TlsSetup => {
                (Level::Warn, None)
            }
            Self::Limit(_)
            | Self::Proxy
            | Self::Unreachable(_)
            | Self::NoRoute(_)
            | Self::Silent(_)
            | Self::Timeout
            | Self::PingTimeout
            | Self::Transport(_)
            | Self::Protocol
            | Self::Truncated
            | Self::Reset
            | Self::GoAway
            | Self::Request => (Level::Debug, None),
        }
    }
}

/// An HTTP/2 error code, including unrecognized wire values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct H2ErrorCode(pub u32);

/// The protocol and any final peer signal seen before the connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpRetiredProtocol {
    Http1,
    Http2 { last_goaway: Option<H2ErrorCode> },
}

/// One request in start order on a connection, retained through body decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpExchange {
    pub connection: crate::ClientConnection,
    /// One-based, including replays and redirects.
    pub ordinal: crate::RequestOrdinal,
    /// The peer-visible HTTP/2 stream number.
    pub stream: Option<crate::StreamId>,
}

#[test]
fn task_termination_has_three_distinct_levels() {
    assert_eq!(HttpFailure::TaskCancelled.level(), Level::Debug);
    assert_eq!(HttpFailure::WorkerRefused(None).level(), Level::Warn);
    assert_eq!(HttpFailure::TaskPanicked.level(), Level::Error);
}

/// One address in one race. A rejected port and a later retry belong to the same attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressAttempt {
    pub connection: crate::ClientConnection,
    pub race: crate::RaceId,
    pub ordinal: crate::AddressOrdinal,
}
