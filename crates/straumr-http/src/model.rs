//! Types shared by http operations and their reports.
use straumr_base::ids::*;
use straumr_tls::model::TlsCause;

pub use straumr_dial::model::{HttpProtocol, SocketFailure, SocketOperation};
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

/// The phase in which a connection attempt failed.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpDialStage {
    /// Waiting for a place in the pool or for the dial of another request, or
    /// handing a new connection to the pool.
    Pool,
    /// Looking up the host that is dialled: the origin, or a proxy on the way to
    /// it.
    Resolve,
    /// Opening a connection to an address of that host or to a Unix socket.
    Dial,
    /// Building the TLS session, negotiating TLS and authenticating the origin.
    Tls,
    /// In what a connector does besides, such as choosing a proxy, TLS with that
    /// and the way through it. Also in one that did not say closer where, or was
    /// cut short before it could. The built-in ones are cut short by the total
    /// timeout.
    Connector,
}

/// The limit of this client that something was over, named after its setting in
/// `Config` where it has one.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpLimit {
    /// `ClientLimits::url_bytes`.
    UrlBytes,
    /// `ClientLimits::request_fields`.
    RequestFields,
    /// `ClientLimits::request_field_bytes`, or over HTTP/2 the limit on what a whole field
    /// section may take, decoded and with the pseudo-fields and the overhead of each field.
    RequestFieldBytes,
    /// More fields than a `HeaderMap` holds, or a longer
    /// name, in a request or a response. Not a setting.
    HeaderMap,
    /// `ClientLimits::interim`.
    InterimResponses,
    /// `ClientLimits::response_head_bytes`.
    /// It bounds as well the trailer section, all interim heads together and the
    /// chunk extensions of an HTTP/1.1 response.
    ResponseHeadBytes,
    /// `ClientLimits::response_fields`,
    /// in a head or in trailers.
    ResponseFields,
    /// The status line, one field line or one chunk-size line of an HTTP/1.1
    /// response exceeded the HTTP/1.1 line limit. Not a setting.
    ResponseLine,
    /// `ClientLimits::h2_response_header_list_size`.
    /// It is for each list of fields in a response, and for those of its interim heads
    /// together.
    ResponseHeaderList,
    /// The encoded HTTP/2 field block was too large. This ends the connection.
    ResponseHeaderBlock,
    /// More `CONTINUATION` frames in one HTTP/2 field block than any response needs. Not a
    /// setting. This and the next two end the connection.
    H2Continuations,
    /// Too many HTTP/2 frames that carry no message, such as `PING`, for the requests
    /// and the content that went over the connection. Not a setting, but it is higher with
    /// more than 100 `ClientLimits::h2_streams`.
    H2ControlFrames,
    /// The server sent HTTP/2 frames that need an answer, and too many of those wait in the
    /// output for it to take them. Not a setting, as [`Self::H2ControlFrames`].
    H2UnreadAnswers,
    /// `Config::wire_limit`.
    WireBody,
    /// The zstd window exceeds the decoder limit.
    DecoderWindow,
    /// `Config::decoded_limit` or
    /// `Request::decoded_limit`.
    DecodedBody,
    /// `ClientLimits::buffered_body`.
    BufferedBody,
}

impl std::fmt::Display for HttpDialStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Pool => "in the pool",
            Self::Resolve => "looking up the host",
            Self::Dial => "connecting",
            Self::Tls => "setting up TLS",
            Self::Connector => "in the connector",
        })
    }
}

impl std::fmt::Display for HttpLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::UrlBytes => "the URL is longer than the client allows",
            Self::RequestFields => "the request has more header fields than the client allows",
            Self::RequestFieldBytes => "the header fields of the request are over the byte limit",
            Self::HeaderMap => "a header map cannot hold the fields",
            Self::InterimResponses => "too many interim responses came before the final one",
            Self::ResponseHeadBytes => "the head of the response is over the byte limit",
            Self::ResponseFields => "the response has more header fields than the client allows",
            Self::ResponseLine => "a line in the head of the response is too long",
            Self::ResponseHeaderBlock => {
                "the encoded HTTP/2 response field block is over the limit"
            }
            Self::ResponseHeaderList => {
                "the header fields of an HTTP/2 response are over the limit"
            }
            Self::H2Continuations => "the server cut an HTTP/2 field block into too many frames",
            Self::H2ControlFrames => "the server sent too many HTTP/2 frames that carry no message",
            Self::H2UnreadAnswers => {
                "too many answers to HTTP/2 frames of the server wait for it to take them"
            }
            Self::DecoderWindow => "the decoder window is over the limit",
            Self::WireBody => "the encoded body of the response is over the limit",
            Self::DecodedBody => "the body of the response is over the limit",
            Self::BufferedBody => "the body of the response is over the limit for collecting it",
        })
    }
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
    pub connection: ClientConnection,
    /// One-based, including replays and redirects.
    pub ordinal: RequestOrdinal,
    /// The peer-visible HTTP/2 stream number.
    pub stream: Option<straumr_base::StreamId>,
}

/// Outcome of closing a client transport after all requests have settled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpShutdown {
    /// Finished all requested operations.
    Complete,
    /// Yielded the slot instead of waiting for a pending close.
    Yielded,
    /// The time allowance ended.
    Expired,
    /// Read the entire drain allowance.
    DrainLimit,
    /// A transport operation failed.
    Failed(std::io::ErrorKind),
}
straumr_base::positions!(
    /// One-based position of a request on its connection.
    RequestOrdinal: std::num::NonZeroU64 => u64
);
