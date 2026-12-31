//! Types shared by http operations and their reports.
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

/// One address in one race. A rejected port and a later retry belong to the same attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressAttempt {
    pub connection: ClientConnection,
    pub race: RaceId,
    pub ordinal: AddressOrdinal,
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

// What a SOCKS proxy answers when it does not connect. The two versions of the
// protocol give the same numbers different meanings.
use std::fmt;

/// Why a SOCKS proxy did not connect, by the version it was asked in.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum SocksReply {
    /// SOCKS 4 and 4a.
    V4(Socks4Reply),
    /// SOCKS 5, in answer to the request to connect.
    V5(Socks5Reply),
}

impl SocksReply {
    /// 4 or 5.
    pub fn version(self) -> u8 {
        match self {
            Self::V4(_) => 4,
            Self::V5(_) => 5,
        }
    }
    /// The byte that the proxy sent.
    pub fn code(self) -> u8 {
        match self {
            Self::V4(reply) => reply.code(),
            Self::V5(reply) => reply.code(),
        }
    }
}

impl fmt::Display for SocksReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SOCKS {} code {}", self.version(), self.code())?;
        let meaning = match self {
            Self::V4(reply) => reply.meaning(),
            Self::V5(reply) => reply.meaning(),
        };
        meaning.map_or(Ok(()), |meaning| write!(f, ", {meaning}"))
    }
}

/// The codes of one version, each with its meaning.
macro_rules! replies {
    ($(#[$meta:meta])* $name:ident ($success:literal) { $($(#[$vmeta:meta])* $variant:ident = $code:literal, $text:literal;)* }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        pub struct $name(u8);
        impl $name {
            $($(#[$vmeta])* pub const $variant: Self = Self($code);)*
            /// Decode the status of a CONNECT request.
            pub fn decode(code: u8) -> Result<(), Self> {
                if code == $success { Ok(()) } else { Err(Self(code)) }
            }
            /// The byte that the proxy sent.
            pub fn code(self) -> u8 { self.0 }
            #[deny(unreachable_patterns)]
            fn meaning(self) -> Option<&'static str> {
                match self.0 {
                    $success => unreachable!("success cannot be a refusal"),
                    $($code => Some($text),)*
                    _ => None,
                }
            }
        }
    };
}

replies! {
    /// A refusal over SOCKS 4. [`REJECTED`](Self::REJECTED) stands for nearly all of
    /// them, whatever the reason.
    Socks4Reply(90) {
        REJECTED = 91, "request rejected or failed";
        IDENT_UNAVAILABLE = 92, "no identd on this host";
        IDENT_MISMATCH = 93, "identd names another user";
    }
}

replies! {
    /// A refusal over SOCKS 5, from RFC 1928.
    Socks5Reply(0) {
        GENERAL_FAILURE = 1, "general failure";
        NOT_ALLOWED = 2, "not allowed by the rules";
        NETWORK_UNREACHABLE = 3, "network unreachable";
        HOST_UNREACHABLE = 4, "host unreachable";
        CONNECTION_REFUSED = 5, "connection refused";
        TTL_EXPIRED = 6, "TTL expired";
        COMMAND_UNSUPPORTED = 7, "command not supported";
        ADDRESS_TYPE_UNSUPPORTED = 8, "address type not supported";
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_means_what_its_version_says() {
        for code in 0..=u8::MAX {
            let four = Socks4Reply::decode(code);
            let five = Socks5Reply::decode(code);
            assert_eq!(four.is_ok(), code == 90);
            assert_eq!(five.is_ok(), code == 0);
            for (version, refusal, known) in [
                (4, four.err().map(SocksReply::V4), (91..=93).contains(&code)),
                (5, five.err().map(SocksReply::V5), (1..=8).contains(&code)),
            ] {
                if let Some(reply) = refusal {
                    assert_eq!((reply.version(), reply.code()), (version, code));
                    assert_eq!(reply.to_string().contains(','), known);
                }
            }
        }
        assert_eq!(Socks5Reply::decode(5), Err(Socks5Reply::CONNECTION_REFUSED));
        assert_eq!(Socks4Reply::decode(91), Err(Socks4Reply::REJECTED));
    }
}

straumr_base::positions!(
    /// One-based position in a race between addresses.
    AddressOrdinal: std::num::NonZeroUsize => usize
);
straumr_base::positions!(
    /// One-based port selection attempt for one address.
    PortAttempt: std::num::NonZeroUsize => usize
);
straumr_base::positions!(
    /// One-based position of a request on its connection.
    RequestOrdinal: std::num::NonZeroU64 => u64
);
