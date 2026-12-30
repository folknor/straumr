use crate::{StatusCode, socket::DialError, tls::TlsPeer};
use std::{error::Error as StdError, fmt, io, sync::Arc};
use straumr_base::{Shown, panics::Contained};
use straumr_diagnostics::SocksReply;
#[cfg(feature = "high-level-client")]
use straumr_diagnostics::{ClientConnection, HttpDialStage};
use straumr_diagnostics::{HttpFailure, HttpLimit, TlsCause};
use straumr_http_core::h2;
#[cfg(feature = "high-level-client")]
use straumr_http_core::h2::{conn::PeerGoAway, frame::StreamId};
use straumr_time::Deadline;
use straumr_tls::tls;

#[cfg(feature = "high-level-client")]
mod client;
#[cfg(feature = "high-level-client")]
use client::CallRecord;
#[cfg(feature = "high-level-client")]
pub use client::RequestBodyFailure;
#[cfg(feature = "high-level-client")]
mod wire;
#[cfg(feature = "high-level-client")]
pub(crate) use client::{Evidence, InvariantSite, Phase, Unbuilt};
#[cfg(feature = "high-level-client")]
pub use wire::WireFailure;

/// The phase in which a connection attempt failed.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectStage {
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

/// Which places a request found none free of. Each is a setting, except that the
/// server can lower the number of streams.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolLimit {
    /// All shared dial registrations are in use.
    PendingDials,
    /// `ClientLimits::origins`, with all of
    /// them in use.
    Origins,
    /// `Config::max_connections_per_host`.
    /// Also when more streams on a connection there would have helped.
    ConnectionsPerHost,
    /// `ClientLimits::connections`.
    Connections,
    /// The server lowered the number of streams it allows at once after this
    /// request had been given a place on the connection.
    Streams,
}

/// The limit of this client that something was over, named after its setting in
/// `Config` where it has one.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    /// `ClientLimits::url_bytes`.
    UrlBytes,
    /// `ClientLimits::request_fields`.
    RequestFields,
    /// `ClientLimits::request_field_bytes`, or over HTTP/2 the 256 KiB that a whole field
    /// section may take, decoded and with the pseudo-fields and the overhead of each field.
    RequestFieldBytes,
    /// More fields than a [`HeaderMap`](crate::HeaderMap) holds, or a longer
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
    /// response, 8 KiB each. Not a setting.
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
    /// The zstd window exceeds 16 MiB.
    DecoderWindow,
    /// `Config::decoded_limit` or
    /// `Request::decoded_limit`.
    DecodedBody,
    /// `ClientLimits::buffered_body`.
    BufferedBody,
}

impl LimitKind {
    fn diagnostic(self) -> HttpLimit {
        match self {
            Self::UrlBytes => HttpLimit::UrlBytes,
            Self::RequestFields => HttpLimit::RequestFields,
            Self::RequestFieldBytes => HttpLimit::RequestFieldBytes,
            Self::HeaderMap => HttpLimit::HeaderMap,
            Self::InterimResponses => HttpLimit::InterimResponses,
            Self::ResponseHeadBytes => HttpLimit::ResponseHeadBytes,
            Self::ResponseFields => HttpLimit::ResponseFields,
            Self::ResponseLine => HttpLimit::ResponseLine,
            Self::ResponseHeaderList => HttpLimit::ResponseHeaderList,
            Self::ResponseHeaderBlock => HttpLimit::ResponseHeaderBlock,
            Self::H2Continuations => HttpLimit::H2Continuations,
            Self::H2ControlFrames => HttpLimit::H2ControlFrames,
            Self::H2UnreadAnswers => HttpLimit::H2UnreadAnswers,
            Self::WireBody => HttpLimit::WireBody,
            Self::DecoderWindow => HttpLimit::DecoderWindow,
            Self::DecodedBody => HttpLimit::DecodedBody,
            Self::BufferedBody => HttpLimit::BufferedBody,
        }
    }
}

/// What failed on this host, whatever the peer and the network did.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalKind {
    /// The system gave no random numbers.
    Random,
    /// No thread could be started for the connection.
    Thread,
    /// The blocking reader service could not admit the request body.
    ReaderAdmission,
    /// No thread could be started for the blocking request body reader.
    ReaderThread,
    /// What drives the connection is gone: its runtime was shut down, or a body's
    /// reader, a forward proxy or a transport of the caller's panicked in it.
    Task,
    /// A socket or a name lookup, as the [`DialError`](crate::socket::DialError)
    /// has it that is the source, or that of the proxy's error.
    /// [`Error::connect_stage`] can say which.
    Socket,
    /// Something in this crate that cannot happen did. A bug here, which no
    /// waiting repairs.
    Invariant,
    /// The decoder of a body could not allocate memory.
    DecoderAllocation,
    /// What makes the logins for a proxy failed by itself. The proxy has refused
    /// nothing. The source has the reason, which can concern another connection.
    LoginProvider,
    /// A connector for proxies has used up what it has: places for logins or for
    /// lookups of a route, or the count of a Digest nonce. Neither the proxy nor
    /// its settings are at fault. The source says which.
    ProxyCapacity,
}

/// What happened. No kind says whether to retry: see `Error::unprocessed`, and
/// `Replay` for what the client can do about it.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ErrorKind {
    /// The request, configuration or connector-provided route cannot be used.
    /// See [`Error::reason`] for the rule that failed.
    Invalid,
    /// A limit of this client was reached.
    Limit(LimitKind),
    /// This host failed.
    Local(LocalKind),
    /// The TLS policy for the origin or the proxy gave no session: its roots do
    /// not load, for one. It is built before each dial, so this one was not made.
    TlsSetup,
    /// The lookup or the dial failed, and it is not known that a socket or a lookup
    /// of this host's was at fault. [`Error::dial`] distinguishes a refusal,
    /// silence and a host without a route, also through a proxy.
    Connect,
    /// The origin's certificate was refused here. [`Error::tls`] has the reason.
    OriginCertificate,
    /// TLS with the origin failed otherwise, in the handshake or later. A server
    /// that refuses this client's certificate over TLS 1.3 says so only after
    /// the handshake. [`Error::tls`] is `None` if the connection under it broke.
    OriginTls,
    /// The certificate of an `https` proxy was refused here.
    ProxyCertificate,
    /// TLS with the proxy failed otherwise.
    ProxyTls,
    /// The proxy failed in another way than those here, or its settings did. What failed
    /// on this side is [`LocalKind::LoginProvider`] or [`LocalKind::ProxyCapacity`].
    Proxy,
    /// The proxy asks for a login, and there is none for it.
    ProxyAuthenticationRequired,
    /// The login for the proxy was refused: by the proxy, by whoever makes the
    /// login, or here, because one of them had refused it earlier. The source says
    /// which of the three.
    ProxyAuthenticationRejected,
    /// A renewed proxy Digest nonce was also stale. The password may still work.
    ProxyDigestRenewalExhausted,
    /// The proxy answered `CONNECT` with this status.
    ProxyRefused(StatusCode),
    /// The SOCKS proxy refused the connection.
    Socks(SocksReply),
    /// No connection was ready within the connect timeout.
    ConnectTimeout,
    /// Neither side moved a byte of a body for the idle timeout.
    IdleTimeout,
    /// The request with all its redirects took longer than it may.
    TotalTimeout,
    /// No final response head came within the head timeout.
    HeadTimeout,
    /// An HTTP/2 ping got no answer in time.
    PingTimeout,
    /// There was no place for the request, which does not wait for one: see
    /// `Config::max_connections_per_host`.
    PoolFull(PoolLimit),
    /// The connection that the request was given stopped taking requests
    /// before this one began on it, or before any of it was sent. The source says why
    /// if it failed.
    ConnectionClosed,
    /// The connection broke. An HTTP/2 server can have said before why it goes
    /// away: see `Error::peer_goaway`.
    Transport,
    /// The peer broke the rules of HTTP. The source says how, also when this side
    /// reset the stream for it.
    Protocol,
    /// The connection ended before the answer did, or before it began. Over TLS
    /// that is an end without the `close_notify` as well. An HTTP/2 server can have
    /// said why it goes away: see `Error::peer_goaway`.
    Truncated,
    /// The reader of the request's body failed, and its error is the source, or
    /// it did not have the declared length, which is a
    /// `BodyMismatch`.
    RequestBody,
    /// A successful answer was complete before this side had handed over all of
    /// the request's body. It says nothing about how much the server took. The
    /// source is the failure that stopped the upload, if one did.
    UploadCutShort,
    /// The body of the response cannot be decoded, for a
    /// `DecodeError`.
    Decode,
    /// The response could not be read as text.
    Text,
    /// The response does not continue the download as asked, or a resumable
    /// upload has no usable offset, for a `ResumeError`.
    Resume,
    /// The JSON of the response cannot be read, for an
    /// `InvalidJson`.
    Json,
    /// The peer reset the HTTP/2 stream with this code. A reset of this side is
    /// [`Self::Protocol`].
    Reset(h2::ErrorCode),
    /// The peer sent a `GOAWAY` with this code that left the stream out.
    GoAway(h2::ErrorCode),
    /// An [`io::Error`] made into this type by `?`, whose payload is none that a
    /// `Response` gave as a reader. It is the source.
    Io,
}

/// A fixed event wins over a nested cause. Other events describe the
/// failure when no connector or TLS detail is available.
enum EventRule {
    Fixed(HttpFailure),
    Fallback(HttpFailure),
    Local,
    Transport,
    Tls(TlsPeer),
}
struct Classification {
    event: EventRule,
    terminal: Option<io::ErrorKind>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Party {
    Host,
    Request,
    Peer,
    Proxy,
    Time,
    Unknown,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionLoss {
    Transport,
    Tls,
    Ping,
    GoAway,
}

impl ErrorKind {
    pub fn party(self) -> Party {
        match self {
            Self::Local(_) | Self::TlsSetup | Self::PoolFull(_) => Party::Host,
            Self::Invalid | Self::RequestBody => Party::Request,
            Self::Limit(
                LimitKind::UrlBytes | LimitKind::RequestFields | LimitKind::RequestFieldBytes,
            ) => Party::Request,
            Self::Proxy
            | Self::ProxyTls
            | Self::ProxyCertificate
            | Self::ProxyAuthenticationRequired
            | Self::ProxyAuthenticationRejected
            | Self::ProxyDigestRenewalExhausted
            | Self::ProxyRefused(_)
            | Self::Socks(_) => Party::Proxy,
            Self::ConnectTimeout
            | Self::TotalTimeout
            | Self::HeadTimeout
            | Self::IdleTimeout
            | Self::PingTimeout => Party::Time,
            Self::Io | Self::Transport | Self::Connect | Self::ConnectionClosed => Party::Unknown,
            Self::Limit(_)
            | Self::OriginTls
            | Self::OriginCertificate
            | Self::Protocol
            | Self::Truncated
            | Self::UploadCutShort
            | Self::Decode
            | Self::Text
            | Self::Resume
            | Self::Json
            | Self::Reset(_)
            | Self::GoAway(_) => Party::Peer,
        }
    }
    pub fn connection_loss(self) -> Option<ConnectionLoss> {
        match self {
            Self::ConnectionClosed | Self::Transport | Self::Truncated => {
                Some(ConnectionLoss::Transport)
            }
            Self::OriginTls | Self::ProxyTls => Some(ConnectionLoss::Tls),
            Self::GoAway(_) => Some(ConnectionLoss::GoAway),
            Self::PingTimeout => Some(ConnectionLoss::Ping),
            _ => None,
        }
    }
    fn classification(self) -> Classification {
        use EventRule::*;
        use HttpFailure as F;
        use io::ErrorKind as Io;
        let (event, terminal) = match self {
            Self::Limit(limit) => (Fixed(F::Limit(limit.diagnostic())), Some(Io::QuotaExceeded)),
            Self::Truncated => (Fixed(F::Truncated), Some(Io::UnexpectedEof)),
            Self::TlsSetup => (Fixed(F::TlsSetup), Some(Io::InvalidInput)),
            Self::TotalTimeout => (Fixed(F::Timeout), Some(Io::ConnectionAborted)),
            Self::ConnectTimeout | Self::IdleTimeout | Self::HeadTimeout => {
                (Fallback(F::Timeout), Some(Io::ConnectionAborted))
            }
            Self::PingTimeout => (Fallback(F::PingTimeout), Some(Io::ConnectionAborted)),
            Self::Local(LocalKind::Socket | LocalKind::ReaderAdmission) => (Local, None),
            Self::Local(LocalKind::ProxyCapacity) => (Local, Some(Io::QuotaExceeded)),
            Self::Local(_) => (Local, Some(Io::Other)),
            Self::OriginCertificate | Self::OriginTls => (Tls(TlsPeer::Origin), None),
            Self::ProxyCertificate | Self::ProxyTls => (Tls(TlsPeer::Proxy), None),
            Self::Proxy
            | Self::ProxyAuthenticationRequired
            | Self::ProxyDigestRenewalExhausted
            | Self::ProxyAuthenticationRejected
            | Self::ProxyRefused(_)
            | Self::Socks(_) => (Fallback(F::Proxy), Some(Io::Other)),
            Self::Connect | Self::Transport | Self::Io => (Transport, None),
            Self::ConnectionClosed => (Transport, Some(Io::ConnectionAborted)),
            Self::Protocol => (Fallback(F::Protocol), Some(Io::InvalidData)),
            Self::Reset(_) => (Fallback(F::Reset), Some(Io::ConnectionReset)),
            Self::GoAway(_) => (Fallback(F::GoAway), Some(Io::ConnectionAborted)),
            Self::Invalid => (Fallback(F::Request), Some(Io::InvalidInput)),
            Self::PoolFull(_) => (Fallback(F::Request), Some(Io::QuotaExceeded)),
            Self::RequestBody | Self::UploadCutShort => (Fallback(F::Request), Some(Io::Other)),
            Self::Decode | Self::Text | Self::Resume | Self::Json => {
                (Fallback(F::Request), Some(Io::InvalidData))
            }
        };
        Classification { event, terminal }
    }
}
fn tls_event(peer: TlsPeer, cause: TlsCause) -> HttpFailure {
    match peer {
        TlsPeer::Origin => HttpFailure::OriginTls(cause),
        TlsPeer::Proxy => HttpFailure::ProxyTls(cause),
        TlsPeer::PacServer => HttpFailure::PacTls(cause),
    }
}

mod connect;
pub use connect::*;
/// The HTTP classification of a failure reported by a particular TLS stream.
pub struct TlsFailure {
    kind: ErrorKind,
    detail: Held<Known>,
}

impl TlsFailure {
    /// Capture both classification and diagnostic before wrapping the stream error.
    pub fn new(peer: TlsPeer, error: &io::Error) -> Self {
        let tls = tls::Error::of(error);
        let certificate = tls.is_some_and(|e| e.certificate().is_some());
        let kind = match (peer, certificate) {
            (TlsPeer::Origin, true) => ErrorKind::OriginCertificate,
            (TlsPeer::Origin, false) => ErrorKind::OriginTls,
            (TlsPeer::Proxy, true) => ErrorKind::ProxyCertificate,
            (TlsPeer::Proxy, false) => ErrorKind::ProxyTls,
            // To find a proxy is a part of using one.
            (TlsPeer::PacServer, _) => ErrorKind::Proxy,
        };
        let detail = match tls {
            Some(error) => Known::Tls(peer, error.clone()),
            None => Known::Told(tls_event(peer, straumr_tls::failure_cause(error))),
        };
        Self {
            kind,
            detail: Contained::new(Arc::new(detail)),
        }
    }

    fn attach(self, source: Arc<dyn StdError + Send + Sync>, plain: bool) -> Error {
        let detail = self.detail.clone();
        let mut failure = Error::caused(
            Reason::StreamTls(Contained::new(Arc::new(self))),
            source,
            plain,
        );
        failure.known = Some(detail);
        failure
    }
}

/// How much of a request the transport took, in the order of progress. It says
/// nothing about what the peer did with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dispatch {
    /// No byte of the HTTP request was written or can still be written. Others
    /// may have been before it: a TLS handshake, or a `CONNECT` and a login at
    /// a proxy.
    NotSent,
    /// A partial write, a possible pending write, or uncertain progress.
    MaybeSent,
    /// The transport accepted the complete request, including its framing.
    Sent,
}

#[derive(Clone)]
pub enum Reason {
    Build(crate::BuildError),
    Context(crate::ContextError),
    #[cfg(feature = "high-level-client")]
    Admission(crate::AdmissionRule),
    #[cfg(feature = "high-level-client")]
    Reserved(crate::ReservedHeader),
    #[cfg(feature = "high-level-client")]
    Setting(crate::InvalidSetting),
    #[cfg(feature = "high-level-client")]
    Decode(crate::DecodeError),
    #[cfg(feature = "high-level-client")]
    Text(crate::TextError),
    #[cfg(feature = "high-level-client")]
    Json(crate::InvalidJson),
    #[cfg(feature = "high-level-client")]
    Resume(crate::ResumeError),

    Connector(Held<ConnectReason>),
    #[cfg(feature = "high-level-client")]
    AcquisitionTimeout(Deadline),
    Limit(LimitKind),
    PoolFull(PoolLimit),
    Local(LocalKind),
    TotalTimeout {
        waiting: Option<crate::socket::DialWait>,
    },
    HeadTimeout,
    IdleTimeout,
    PingTimeout,
    Transport,
    Truncated,
    ConnectionClosed,
    UploadCutShort,
    Io,
    StreamTls(Held<TlsFailure>),
    #[cfg(feature = "high-level-client")]
    BodyLength(crate::BodyMismatch),
    #[cfg(feature = "high-level-client")]
    Reader(Held<io::Error>),
    #[cfg(feature = "high-level-client")]
    Wire(Arc<WireFailure>),
}
impl Reason {
    fn kind(&self) -> ErrorKind {
        match self {
            Self::Build(_) | Self::Context(_) => ErrorKind::Invalid,
            #[cfg(feature = "high-level-client")]
            Self::Admission(_) | Self::Reserved(_) | Self::Setting(_) => ErrorKind::Invalid,
            #[cfg(feature = "high-level-client")]
            Self::Decode(crate::DecodeError::Window { .. }) => {
                ErrorKind::Limit(LimitKind::DecoderWindow)
            }
            #[cfg(feature = "high-level-client")]
            Self::Decode(_) => ErrorKind::Decode,
            #[cfg(feature = "high-level-client")]
            Self::Text(_) => ErrorKind::Text,
            #[cfg(feature = "high-level-client")]
            Self::Json(_) => ErrorKind::Json,
            #[cfg(feature = "high-level-client")]
            Self::Resume(_) => ErrorKind::Resume,
            Self::Connector(c) => c.kind(),
            #[cfg(feature = "high-level-client")]
            Self::AcquisitionTimeout(_) => ErrorKind::ConnectTimeout,
            Self::Limit(k) => ErrorKind::Limit(*k),
            Self::PoolFull(k) => ErrorKind::PoolFull(*k),
            Self::Local(k) => ErrorKind::Local(*k),
            Self::TotalTimeout { .. } => ErrorKind::TotalTimeout,
            Self::HeadTimeout => ErrorKind::HeadTimeout,
            Self::IdleTimeout => ErrorKind::IdleTimeout,
            Self::PingTimeout => ErrorKind::PingTimeout,
            Self::Transport => ErrorKind::Transport,
            Self::Truncated => ErrorKind::Truncated,
            Self::ConnectionClosed => ErrorKind::ConnectionClosed,
            Self::UploadCutShort => ErrorKind::UploadCutShort,
            Self::Io => ErrorKind::Io,
            Self::StreamTls(e) => e.kind,
            #[cfg(feature = "high-level-client")]
            Self::BodyLength(_) | Self::Reader(_) => ErrorKind::RequestBody,
            #[cfg(feature = "high-level-client")]
            Self::Wire(e) => e.kind(),
        }
    }
    #[cfg(feature = "high-level-client")]
    fn limit(&self) -> Option<ConnectLimit> {
        match self {
            Self::Connector(c) => match &***c {
                ConnectReason::Timeout { limit, .. } => Some(*limit),
                _ => None,
            },
            Self::AcquisitionTimeout(d) => Some(ConnectLimit::Deadline(*d)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Provenance {
    Ordinary,
    ResponseRead,
}

/// What an error of ours holds of somebody else's. The last copy can go in the task of a
/// connection, because a caller gave up, for one. If it panics there, that must not cost the
/// others on the connection their answers.
type Held<T> = Contained<Arc<T>>;

#[derive(Clone)]
struct Cause {
    error: Held<dyn StdError + Send + Sync>,
    /// Whoever attached it says that its `Debug` quotes nobody.
    plain: bool,
}
impl Cause {
    fn error(&self) -> &(dyn StdError + Send + Sync + 'static) {
        &**self.error
    }
}

/// What is known of the cause beside its type.
enum Known {
    #[cfg(feature = "high-level-client")]
    Construction(crate::ConstructionError),
    /// Identified by the owner of the TLS stream.
    Tls(TlsPeer, tls::Error),
    /// A diagnostic reported by the connector.
    Told(HttpFailure),
}

/// A client failure. Compare [Self::kind] for classification. The same
/// kind can describe failures on different hops, streams or dispatch paths.
///
/// `Display` is a sentence about this error alone, and the cause is in
/// `source()`. `Debug` prints that cause if it is known to quote nobody, and
/// otherwise at most its [`io::ErrorKind`]: the error of a TLS factory, a
/// resolver or a body's reader can hold anything.
#[derive(Clone)]
pub struct Error {
    failure: Arc<Reason>,
    source: Option<Cause>,
    /// It can have a cause that a signer or a verifier of the caller's gave.
    known: Option<Held<Known>>,
    connect_stage: Option<ConnectStage>,
    // Attached only for the current call. A foreign connector's context
    // cannot supply a stream, origin or lost attempts to this one.
    #[cfg(feature = "high-level-client")]
    call: Option<Box<CallRecord>>,
    provenance: Provenance,
}
impl Error {
    /// An error that belongs to no request, until the client reports it as the
    /// failure of one.
    pub fn new(failure: Reason) -> Self {
        Self {
            failure: Arc::new(failure),
            source: None,
            known: None,
            connect_stage: None,
            #[cfg(feature = "high-level-client")]
            call: None,
            provenance: Provenance::Ordinary,
        }
    }

    fn foreign(reason: Reason, source: impl StdError + Send + Sync + 'static) -> Self {
        Self::caused(reason, Arc::new(source), false)
    }
    fn caused(kind: Reason, error: Arc<dyn StdError + Send + Sync>, plain: bool) -> Self {
        Self {
            source: Some(Cause {
                error: Contained::new(error),
                plain,
            }),
            ..Self::new(kind)
        }
    }

    /// The failure of a TLS stream with `peer`, in the handshake or later, with
    /// the stream's own `error` as its cause.
    ///
    /// Only whoever runs that TLS knows whose it is, so use this right there.
    /// Never around code of others: a factory can fail with the TLS error of
    /// another connection.
    pub fn from_tls(peer: TlsPeer, error: impl Into<Arc<io::Error>>) -> Self {
        let error: Arc<io::Error> = error.into();
        TlsFailure::new(peer, &error).attach(error, false)
    }

    pub fn reason(&self) -> &Reason {
        &self.failure
    }
    #[cfg(feature = "high-level-client")]
    pub(crate) fn invalid(why: crate::BuildError) -> Self {
        Self::new(Reason::Build(why))
    }
    #[cfg(feature = "high-level-client")]
    pub(crate) fn context(why: crate::ContextError) -> Self {
        Self::new(Reason::Context(why))
    }

    /// What the stream of a [`Transport`](crate::Transport) reported while an
    /// answer was waited for, by its
    /// [`tls_peer`](crate::Transport::tls_peer). An end where none may be is
    /// [`ErrorKind::Truncated`], an error of TLS is that of its peer, and
    /// anything else is [`ErrorKind::Transport`]. For a driver of another protocol
    /// over the connectors here.
    pub fn from_stream(peer: Option<TlsPeer>, error: impl Into<Arc<io::Error>>) -> Self {
        Self::broken(peer, true, error)
    }

    /// The connection failed under a request. A read that finds an end where none
    /// may be has found the answer cut off. It is that also if an earlier write
    /// heard of it first.
    pub(crate) fn broken(
        peer: Option<TlsPeer>,
        reading: bool,
        error: impl Into<Arc<io::Error>>,
    ) -> Self {
        let error: Arc<io::Error> = error.into();
        let cut_off = reading && error.kind() == io::ErrorKind::UnexpectedEof;
        let mut broken = match peer {
            Some(peer) if tls::Error::of(&error).is_some() => Self::from_tls(peer, error),
            _ => Self::caused(Reason::Transport, error, false),
        };
        if cut_off {
            broken.failure = Arc::new(Reason::Truncated);
        }
        broken
    }

    #[cfg(feature = "high-level-client")]
    pub(crate) fn timeout(stage: ConnectStage, end: Deadline) -> Self {
        Self {
            connect_stage: Some(stage),
            ..Self::new(Reason::AcquisitionTimeout(end))
        }
    }
    pub fn connector(&self) -> Option<&ConnectReason> {
        match self.reason() {
            Reason::Connector(reason) => Some(reason),
            _ => None,
        }
    }
    pub fn dial(&self) -> Option<DialKind> {
        match self.connector()? {
            ConnectReason::Dial(d) => Some(d.kind()),
            _ => None,
        }
    }
    /// Also includes a timeout reported by the operating system or resolver.
    pub fn ran_out(&self) -> bool {
        self.is_timeout()
            || self.dial() == Some(DialKind::Silent)
            || matches!(self.connector(), Some(ConnectReason::Dial(d)) if d.kind() == DialKind::UnknownName && d.io_kind() == io::ErrorKind::TimedOut)
    }
    /// Where the request was when it ran out of time, unless the error knows.
    #[cfg(feature = "high-level-client")]
    pub(crate) fn timed_out_in(mut self, stage: Option<ConnectStage>) -> Self {
        if matches!(
            self.kind(),
            ErrorKind::ConnectTimeout | ErrorKind::TotalTimeout
        ) {
            self.connect_stage = self.connect_stage.or(stage);
        }
        self
    }

    pub fn kind(&self) -> ErrorKind {
        self.failure.kind()
    }

    /// Whether one of the client's own time limits ended the request. An
    /// address that the system gave up on is [`ErrorKind::Connect`] and not
    /// one of these.
    pub fn is_timeout(&self) -> bool {
        self.kind().party() == Party::Time
    }

    /// The failure in the words of the diagnostics. What this client judged by itself comes
    /// first, then what TLS or a dial is known to have said, and last the kind alone.
    pub fn diagnostic(&self) -> HttpFailure {
        let event = self.kind().classification().event;
        let source = self.source.as_ref().map(Cause::error);
        if !matches!(event, EventRule::Fixed(_)) {
            if let Some((peer, error)) = self.tls() {
                return tls_event(peer, TlsCause::Tls(error.diagnostic()));
            }

            if let Some(ConnectReason::Dial(dial)) = self.connector() {
                return dial.diagnostic();
            }
            if let Some(Known::Told(told)) = self.known() {
                return *told;
            }
        }
        let io = source.and_then(|source| source.downcast_ref::<io::Error>());
        match event {
            EventRule::Local => match self.kind() {
                ErrorKind::Local(LocalKind::Thread) => {
                    HttpFailure::WorkerRefused(io.map(io::Error::kind))
                }
                ErrorKind::Local(LocalKind::Task) => HttpFailure::TaskCancelled,
                _ => HttpFailure::Local(io.map(io::Error::kind)),
            },
            EventRule::Transport => HttpFailure::Transport(io.map(io::Error::kind)),
            EventRule::Tls(peer) => tls_event(
                peer,
                io.map_or(TlsCause::Unknown, straumr_tls::failure_cause),
            ),
            EventRule::Fallback(failure) | EventRule::Fixed(failure) => failure,
        }
    }

    /// The connection phase, when it is known. A total timeout has one as well if
    /// it ended the request while that was getting a connection.
    pub fn connect_stage(&self) -> Option<ConnectStage> {
        self.connect_stage
    }

    /// The TLS error behind this one, and whether it is of the TLS with the origin,
    /// with a proxy or with the server of a PAC script. `None` if there is none or if it is not known whose it is,
    /// as for a custom connector that does not say so in
    /// [`Transport::tls_peer`](crate::Transport::tls_peer).
    ///
    /// The TLS of a proxy under that of the origin is no such error either, but a
    /// failure of the connection to the origin's. For it, give the `io::Error` in
    /// `source()` to [`transport_error`](straumr_tls::transport_error) and what
    /// comes out to [`tls::Error::of`].
    pub fn tls(&self) -> Option<(TlsPeer, &tls::Error)> {
        match self.known()? {
            Known::Tls(peer, error) => Some((*peer, error)),
            Known::Told(_) => None,
            #[cfg(feature = "high-level-client")]
            Known::Construction(_) => None,
        }
    }

    fn known(&self) -> Option<&Known> {
        self.known.as_ref().map(|known| &***known)
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = f.debug_struct("Error");
        out.field("kind", &self.kind());
        if let Some(stage) = &self.connect_stage {
            out.field("connect_stage", stage);
        }
        if let Some(tls) = &self.tls() {
            out.field("tls", tls);
        }
        #[cfg(feature = "high-level-client")]
        if let Some(call) = &self.call {
            let evidence = &call.evidence;
            out.field("evidence", evidence);
        }
        #[cfg(feature = "high-level-client")]
        if let Some(lost) = self.call.as_ref().and_then(|call| call.lost.as_ref()) {
            let attempts = lost.iter().take(4).map(Error::kind);
            out.field(
                "lost_attempts",
                &std::fmt::from_fn(|f| f.debug_list().entries(attempts.clone()).finish()),
            );
            out.field("omitted_attempts", &lost.len().saturating_sub(4));
        }
        if let Some(error) = self.source() {
            if self.source.as_ref().is_some_and(|cause| cause.plain) {
                out.field("source", &error);
            } else {
                out.field("source", &Shown::new(error, crate::known));
            }
        }
        out.finish_non_exhaustive()
    }
}

impl fmt::Display for ConnectStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pool => "in the pool",
            Self::Resolve => "looking up the host",
            Self::Dial => "connecting",
            Self::Tls => "setting up TLS",
            Self::Connector => "in the connector",
        })
    }
}

impl fmt::Display for LimitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "the request or the client's configuration cannot be used",
            Self::Limit(limit) => return limit.fmt(f),
            Self::Local(LocalKind::Random) => "the system gave no random numbers",
            Self::Local(LocalKind::Thread) => "no thread could be started for the connection",
            Self::Local(LocalKind::ReaderAdmission) => {
                "the blocking reader service could not admit the request body"
            }
            Self::Local(LocalKind::ReaderThread) => {
                "no thread could be started for the request body reader"
            }
            Self::Local(LocalKind::Task) => "the task that drives the connection is gone",
            Self::Local(LocalKind::Socket) => "this host could not set up a connection",
            Self::Local(LocalKind::DecoderAllocation) => {
                "the decoder of the body could not allocate memory"
            }
            Self::Local(LocalKind::LoginProvider) => "what makes the logins for the proxy failed",
            Self::Local(LocalKind::ProxyCapacity) => {
                "the connector for proxies has used up its capacity"
            }
            Self::Local(LocalKind::Invariant) => "the HTTP client broke an invariant of its own",
            Self::TlsSetup => "the TLS policy cannot be used",
            Self::Connect => "no connection could be made",
            Self::OriginCertificate => "the certificate of the origin was refused",
            Self::OriginTls => "TLS with the origin failed",
            Self::ProxyCertificate => "the certificate of the proxy was refused",
            Self::ProxyTls => "TLS with the proxy failed",
            Self::Proxy => "the proxy failed",
            Self::ProxyAuthenticationRequired => "the proxy requires a login",
            Self::ProxyDigestRenewalExhausted => "proxy Digest nonce renewal exhausted",
            Self::ProxyAuthenticationRejected => "the login for the proxy was refused",
            Self::ProxyRefused(status) => {
                return write!(
                    f,
                    "the proxy refused the tunnel with status {}",
                    status.as_u16()
                );
            }
            Self::Socks(reply) => {
                return write!(f, "the proxy refused the connection ({reply})");
            }
            Self::ConnectTimeout => "no connection was ready within the connect timeout",
            Self::IdleTimeout => "no body data moved within the idle timeout",
            Self::TotalTimeout => "the request did not end within the total timeout",
            Self::HeadTimeout => "no response came within the head timeout",
            Self::PingTimeout => "the server did not answer an HTTP/2 ping in time",
            Self::PoolFull(limit) => match limit {
                PoolLimit::PendingDials => "the shared dial queues are full",
                PoolLimit::Origins => "the pool has connections to too many origins",
                PoolLimit::ConnectionsPerHost => "the pool has no free connection for the origin",
                PoolLimit::Connections => "the pool has too many connections",
                PoolLimit::Streams => "the server allows no further stream on the connection",
            },
            Self::ConnectionClosed => "the connection closed before the request began on it",
            Self::Transport => "the connection broke",
            Self::Protocol => "the server broke the HTTP protocol",
            Self::Truncated => "the connection ended before the response did",
            Self::RequestBody => "the body of the request could not be read",
            Self::UploadCutShort => "the server answered before the request body was sent",
            Self::Text => "the response text is not UTF-8",
            Self::Decode => "the body of the response cannot be decoded",
            Self::Resume => "the response does not fit the transfer being resumed",
            Self::Json => "the JSON of the response cannot be read",
            Self::Reset(code) => return write!(f, "the server reset the stream ({code})"),
            Self::GoAway(code) => {
                return write!(f, "the server's GOAWAY excluded this stream ({code})");
            }
            Self::Io => "input or output outside the HTTP client failed",
        })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind().fmt(f)?;
        match (self.kind(), self.connect_stage) {
            (
                ErrorKind::Connect
                | ErrorKind::ConnectTimeout
                | ErrorKind::TotalTimeout
                | ErrorKind::Local(LocalKind::Socket),
                Some(stage),
            ) => write!(f, ", {stage}"),
            _ => Ok(()),
        }?;
        #[cfg(not(feature = "high-level-client"))]
        {
            Ok(())
        }
        // Where the kind says that the connection ended, which can have come of it.
        #[cfg(feature = "high-level-client")]
        match (self.kind().connection_loss(), self.peer_goaway()) {
            (
                Some(ConnectionLoss::Transport | ConnectionLoss::Tls | ConnectionLoss::Ping),
                Some(PeerGoAway { code, .. }),
            ) => write!(f, "; the peer sent GOAWAY ({code}) on the connection"),
            _ => Ok(()),
        }
    }
}

impl StdError for Error
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self.reason() {
            #[cfg(feature = "high-level-client")]
            Reason::Wire(e) => Some(e.cause()),
            #[cfg(feature = "high-level-client")]
            Reason::BodyLength(e) => Some(e),
            #[cfg(feature = "high-level-client")]
            Reason::Reader(e) => Some(&***e),
            Reason::Build(e) => Some(e),
            Reason::Context(e) => Some(e),
            #[cfg(feature = "high-level-client")]
            Reason::Admission(e) => Some(e),
            #[cfg(feature = "high-level-client")]
            Reason::Reserved(e) => Some(e),
            #[cfg(feature = "high-level-client")]
            Reason::Setting(e) => Some(e),
            #[cfg(feature = "high-level-client")]
            Reason::Decode(e) => Some(e),
            #[cfg(feature = "high-level-client")]
            Reason::Text(e) => Some(e),
            #[cfg(feature = "high-level-client")]
            Reason::Json(e) => Some(e),
            #[cfg(feature = "high-level-client")]
            Reason::Resume(e) => Some(e),
            _ => Some(self.source.as_ref()?.error()),
        }
    }
}

/// With this error as the payload. `From` in the other direction does not get it back:
/// it does so only with a payload that a `Response` gave as a reader.
///
/// A failure of the client is final, so none is `TimedOut`, `WouldBlock` or
/// `Interrupted`, which tell a reader to go on: a timeout is
/// [`ConnectionAborted`](io::ErrorKind::ConnectionAborted). Ask
/// [`Error::is_timeout`] for it.
impl From<Error> for io::Error {
    fn from(mut error: Error) -> Self {
        use io::ErrorKind as Io;
        error.provenance = Provenance::Ordinary;
        let below = || {
            if let Some(ConnectReason::Dial(dial)) = error.connector() {
                return Some(dial.io_kind());
            }
            let source = error.source.as_ref()?.error();
            Some(source.downcast_ref::<io::Error>()?.kind())
        };
        let kind = error.kind().classification().terminal.unwrap_or_else(|| {
            match below().unwrap_or(Io::Other) {
                Io::Interrupted => Io::ConnectionAborted,
                kind => straumr_time::terminal_timeout(kind).unwrap_or(kind),
            }
        });
        Self::new(kind, error)
    }
}

impl Error {
    fn recover(error: io::Error, ours: impl FnOnce(&Self) -> bool) -> Self {
        let payload = error.get_ref().and_then(|e| e.downcast_ref::<Self>());
        match payload.filter(|error| ours(error)) {
            Some(own) => Self {
                provenance: Provenance::Ordinary,
                ..own.clone()
            },
            None => Self::foreign(Reason::Io, error),
        }
    }
}

/// Gives back the error of a `Response` that failed as a reader,
/// from the `io::Error` that it gave. Anything else says nothing about the request that
/// was answered: it becomes [`ErrorKind::Io`], with the `io::Error` as its source.
///
/// So does an `io::Error` that somebody else made of an [`Error`], perhaps the writer
/// that a response was copied to, of the failure of a request of its own. That includes
/// one made of what `Response::chunk` or
/// `Response::bytes_stream` gave.
///
/// It cannot tell two responses apart. If the writer reads another one and passes on
/// what that gave, or puts its payload into an `io::Error` of its own, the error is
/// about the request of that other one, which its `origin` names. To
/// know for certain which side failed, read with
/// `Response::chunk_into`, which gives an [`Error`], and
/// write what it read yourself.
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::recover(e, |error| error.provenance == Provenance::ResponseRead)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(all(test, feature = "high-level-client"))]
mod tests;
