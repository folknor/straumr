use crate::{StatusCode, socket::DialError, tls::TlsPeer};
use std::{error::Error as StdError, fmt, io, sync::Arc};
use straumr_base::{Shown, panics::Contained};
use straumr_diagnostics::{ClientConnection, HttpDialStage, HttpFailure, HttpLimit, TlsCause};
use straumr_http_core::h2::{self, conn::PeerGoAway, frame::StreamId};
use straumr_time::Deadline;
use straumr_time::SocksReply;
use straumr_tls::tls;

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

impl ConnectStage {
    fn diagnostic(self) -> HttpDialStage {
        match self {
            Self::Pool => HttpDialStage::Pool,
            Self::Resolve => HttpDialStage::Resolve,
            Self::Dial => HttpDialStage::Dial,
            Self::Tls => HttpDialStage::Tls,
            Self::Connector => HttpDialStage::Connector,
        }
    }
}

/// Which places a request found none free of. Each is a setting, except that the
/// server can lower the number of streams.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolLimit {
    /// All shared dial registrations are in use.
    PendingDials,
    /// [`ClientLimits::origins`](crate::ClientLimits::origins), with all of
    /// them in use.
    Origins,
    /// [`Config::max_connections_per_host`](crate::Config::max_connections_per_host).
    /// Also when more streams on a connection there would have helped.
    ConnectionsPerHost,
    /// [`ClientLimits::connections`](crate::ClientLimits::connections).
    Connections,
    /// The server lowered the number of streams it allows at once after this
    /// request had been given a place on the connection.
    Streams,
}

/// The limit of this client that something was over, named after its setting in
/// [`Config`](crate::Config) where it has one.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    /// [`ClientLimits::url_bytes`](crate::ClientLimits::url_bytes).
    UrlBytes,
    /// [`ClientLimits::request_fields`](crate::ClientLimits::request_fields).
    RequestFields,
    /// [`ClientLimits::request_field_bytes`](crate::ClientLimits::request_field_bytes).
    RequestFieldBytes,
    /// More fields than a [`HeaderMap`](crate::HeaderMap) holds, or a longer
    /// name, in a request or a response. Not a setting.
    HeaderMap,
    /// [`ClientLimits::interim`](crate::ClientLimits::interim).
    InterimResponses,
    /// [`ClientLimits::h1_response_head_bytes`](crate::ClientLimits::h1_response_head_bytes).
    /// It bounds as well the trailer section, all interim heads together and the
    /// chunk extensions of an HTTP/1.1 response.
    ResponseHeadBytes,
    /// [`ClientLimits::h1_response_fields`](crate::ClientLimits::h1_response_fields),
    /// in a head or in trailers.
    ResponseFields,
    /// The status line, one field line or one chunk-size line of an HTTP/1.1
    /// response, 8 KiB each. Not a setting.
    ResponseLine,
    /// [`ClientLimits::h2_response_header_list_size`](crate::ClientLimits::h2_response_header_list_size).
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
    /// more than 100 [`ClientLimits::h2_streams`](crate::ClientLimits::h2_streams).
    H2ControlFrames,
    /// The server sent HTTP/2 frames that need an answer, and too many of those wait in the
    /// output for it to take them. Not a setting, as [`Self::H2ControlFrames`].
    H2UnreadAnswers,
    /// [`Config::wire_limit`](crate::Config::wire_limit).
    WireBody,
    /// The zstd window exceeds 16 MiB.
    DecoderWindow,
    /// [`Config::decoded_limit`](crate::Config::decoded_limit) or
    /// [`Request::decoded_limit`](crate::Request::decoded_limit).
    DecodedBody,
    /// [`ClientLimits::buffered_body`](crate::ClientLimits::buffered_body).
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
}

/// What happened. No kind says whether to retry: see [`Error::unprocessed`], and
/// [`Replay`](crate::Replay) for what the client can do about it.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ErrorKind {
    /// The request, configuration or connector-provided route cannot be used.
    /// The source says why, an [`InvalidRequest`](crate::InvalidRequest), an
    /// [`InvalidSetting`](crate::InvalidSetting) or a
    /// [`ReservedHeader`](crate::ReservedHeader) for most.
    Invalid,
    /// A limit of this client was reached.
    Limit(LimitKind),
    /// This host failed.
    Local(LocalKind),
    /// The TLS policy for the origin or the proxy gave no session: its roots do
    /// not load, for one. It is built before each dial, so this one was not made.
    TlsSetup,
    /// The lookup or the dial failed, and it is not known that a socket or a lookup
    /// of this host's was at fault. See [`Error::connect_stage`]. For the built-in connectors the source is a
    /// [`DialError`](crate::socket::DialError), which tells a refusal from silence
    /// and from a host without a route.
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
    /// The proxy failed in another way than those here, or its settings did.
    Proxy,
    /// The proxy asks for a login, and there is none for it.
    ProxyAuthenticationRequired,
    /// The login for the proxy was refused: by the proxy, by whoever makes the
    /// login, or here, because one of them had refused it earlier. The source says
    /// which of the three.
    ProxyAuthenticationRejected,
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
    /// [`Config::max_connections_per_host`](crate::Config::max_connections_per_host).
    PoolFull(PoolLimit),
    /// The connection that the request was given stopped taking requests
    /// before this one began on it, or before any of it was sent. The source says why
    /// if it failed.
    ConnectionClosed,
    /// The connection broke. An HTTP/2 server can have said before why it goes
    /// away: see [`Error::peer_goaway`].
    Transport,
    /// The peer broke the rules of HTTP. The source says how, also when this side
    /// reset the stream for it.
    Protocol,
    /// The connection ended before the answer did, or before it began. Over TLS
    /// that is an end without the `close_notify` as well. An HTTP/2 server can have
    /// said why it goes away: see [`Error::peer_goaway`].
    Truncated,
    /// The reader of the request's body failed, and its error is the source, or
    /// it did not have the declared length, which is a
    /// [`BodyMismatch`](crate::BodyMismatch).
    RequestBody,
    /// A successful answer was complete before this side had handed over all of
    /// the request's body. It says nothing about how much the server took. The
    /// source is the failure that stopped the upload, if one did.
    UploadCutShort,
    /// The body of the response cannot be decoded, for a
    /// [`DecodeError`](crate::DecodeError).
    Decode,
    /// The response does not continue the download as asked, or a resumable
    /// upload has no usable offset, for a [`ResumeError`](crate::ResumeError).
    Resume,
    /// The JSON of the response cannot be read, for an
    /// [`InvalidJson`](crate::InvalidJson).
    Json,
    /// The peer reset the HTTP/2 stream with this code. A reset of this side is
    /// [`Self::Protocol`].
    Reset(h2::ErrorCode),
    /// The peer sent a `GOAWAY` with this code that left the stream out.
    GoAway(h2::ErrorCode),
    /// An [`io::Error`] made into this type by `?`, whose payload is none that a
    /// [`Response`](crate::Response) gave as a reader. It is the source.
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
    timeout: bool,
}
impl ErrorKind {
    fn classification(self) -> Classification {
        use EventRule::*;
        use HttpFailure as F;
        use io::ErrorKind as Io;
        let (event, terminal, timeout) = match self {
            Self::Limit(limit) => (
                Fixed(F::Limit(limit.diagnostic())),
                Some(Io::QuotaExceeded),
                false,
            ),
            Self::Truncated => (Fixed(F::Truncated), Some(Io::UnexpectedEof), false),
            Self::TlsSetup => (Fixed(F::TlsSetup), Some(Io::InvalidInput), false),
            Self::TotalTimeout => (Fixed(F::Timeout), Some(Io::ConnectionAborted), true),
            Self::ConnectTimeout | Self::IdleTimeout | Self::HeadTimeout => {
                (Fallback(F::Timeout), Some(Io::ConnectionAborted), true)
            }
            Self::PingTimeout => (Fallback(F::PingTimeout), Some(Io::ConnectionAborted), true),
            Self::Local(LocalKind::Socket) => (Local, None, false),
            Self::Local(_) => (Local, Some(Io::Other), false),
            Self::OriginCertificate | Self::OriginTls => (Tls(TlsPeer::Origin), None, false),
            Self::ProxyCertificate | Self::ProxyTls => (Tls(TlsPeer::Proxy), None, false),
            Self::Proxy
            | Self::ProxyAuthenticationRequired
            | Self::ProxyAuthenticationRejected
            | Self::ProxyRefused(_)
            | Self::Socks(_) => (Fallback(F::Proxy), Some(Io::Other), false),
            Self::Connect | Self::Transport | Self::Io => (Transport, None, false),
            Self::ConnectionClosed => (Transport, Some(Io::ConnectionAborted), false),
            Self::Protocol => (Fallback(F::Protocol), Some(Io::InvalidData), false),
            Self::Reset(_) => (Fallback(F::Reset), Some(Io::ConnectionReset), false),
            Self::GoAway(_) => (Fallback(F::GoAway), Some(Io::ConnectionAborted), false),
            Self::Invalid => (Fallback(F::Request), Some(Io::InvalidInput), false),
            Self::PoolFull(_) => (Fallback(F::Request), Some(Io::QuotaExceeded), false),
            Self::RequestBody | Self::UploadCutShort => {
                (Fallback(F::Request), Some(Io::Other), false)
            }
            Self::Decode | Self::Resume | Self::Json => {
                (Fallback(F::Request), Some(Io::InvalidData), false)
            }
        };
        Classification {
            event,
            terminal,
            timeout,
        }
    }
}
fn tls_event(peer: TlsPeer, cause: TlsCause) -> HttpFailure {
    match peer {
        TlsPeer::Origin => HttpFailure::OriginTls(cause),
        TlsPeer::Proxy => HttpFailure::ProxyTls(cause),
        TlsPeer::PacServer => HttpFailure::PacTls(cause),
    }
}

impl ErrorKind {
    /// The kind of a failed lookup or dial. For a connector whose error has another
    /// source than this one: otherwise [`Error::from_dial`] does it all.
    pub fn of_dial(error: &DialError) -> Self {
        match error {
            DialError::Local(_) => Self::Local(LocalKind::Socket),
            DialError::Expired => Self::ConnectTimeout,
            _ => Self::Connect,
        }
    }
}

/// The HTTP classification of a failure reported by a particular TLS stream.
pub struct TlsFailure {
    kind: ErrorKind,
    detail: Known,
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
        Self { kind, detail }
    }

    fn attach(self, source: Arc<dyn StdError + Send + Sync>, plain: bool) -> Error {
        let mut failure = Error::caused(self.kind, source, plain);
        failure.known = Some(Contained::new(Arc::new(self.detail)));
        failure
    }

    /// Retain the connector's cause with the same Debug contract as [Error::with_plain_source].
    pub fn with_plain_source(self, source: impl StdError + Send + Sync + 'static) -> Error {
        self.attach(Arc::new(source), true)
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

impl Dispatch {
    pub(crate) fn join(self, other: Self) -> Self {
        use Dispatch::*;
        match (self, other) {
            (Sent, _) | (_, Sent) => Sent,
            (MaybeSent, _) | (_, MaybeSent) => MaybeSent,
            (NotSent, NotSent) => NotSent,
        }
    }
}

/// A connection is known before admission, but only a successful begin
/// supplies reuse evidence and, for HTTP/2, a stream identifier.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Phase {
    Unsent,
    Dial(ClientConnection),
    Reserved(ClientConnection),
    Begun {
        connection: ClientConnection,
        reused: bool,
        stream: Option<StreamId>,
    },
}

/// What is known of the request that an error is about. The client makes it from
/// what it recorded of that very exchange, and [`Unbuilt`] for a request that
/// never got to a client.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Evidence {
    pub phase: Phase,
    pub dispatch: Dispatch,
    pub unprocessed: bool,
    pub redirected: bool,
    pub goaway: Option<PeerGoAway>,
    pub ended_without_input: bool,
}

impl Evidence {
    pub(crate) fn connection(&self) -> Option<ClientConnection> {
        match self.phase {
            Phase::Unsent => None,
            Phase::Dial(connection)
            | Phase::Reserved(connection)
            | Phase::Begun { connection, .. } => Some(connection),
        }
    }
    pub(crate) fn reused(&self) -> Option<bool> {
        if let Phase::Begun { reused, .. } = self.phase {
            Some(reused)
        } else {
            None
        }
    }

    pub(crate) fn unsent() -> Self {
        Self {
            phase: Phase::Unsent,
            dispatch: Dispatch::NotSent,
            unprocessed: true,
            redirected: false,
            goaway: None,
            ended_without_input: false,
        }
    }
    pub(crate) fn redirect(&mut self, dispatch: Dispatch) {
        self.dispatch = self.dispatch.join(dispatch).join(Dispatch::MaybeSent);
        self.unprocessed = false;
        self.redirected = true;
    }
    pub(crate) fn loss(&mut self, lost: &Error) {
        self.dispatch = self
            .dispatch
            .join(lost.dispatch().unwrap_or(Dispatch::MaybeSent));
        self.unprocessed &= lost.unprocessed();
    }
}

/// Why a request could not be made. Only what makes one gives this. It becomes an
/// [`Error`] that says that nothing was sent, which no error that exists already
/// can be turned into: that one could be about a request that was.
pub(crate) enum Unbuilt {
    Construction(crate::ConstructionError),
    Invalid(crate::InvalidRequest),
    /// A header map cannot hold the field.
    HeaderMap,
    /// There was no random boundary for a multipart form.
    Random(straumr_crypto::rng::RngError),
}
impl From<Unbuilt> for Error {
    fn from(why: Unbuilt) -> Self {
        let error = match why {
            Unbuilt::Construction(detail) => {
                let detail_rule = detail.rule();
                Self {
                    known: Some(Contained::new(Arc::new(Known::Construction(detail)))),
                    ..Self::invalid(detail_rule)
                }
            }
            Unbuilt::Invalid(why) => Self::invalid(why),
            Unbuilt::HeaderMap => Self::limit(LimitKind::HeaderMap),
            Unbuilt::Random(e) => Self::with_source(ErrorKind::Local(LocalKind::Random), e),
        };
        // As of a call that failed before it had a connection.
        let evidence = Evidence::unsent();
        Self {
            call: Some(CallRecord::new(evidence)),
            ..error
        }
    }
}

/// The limit behind a connect timeout. Whoever ended the attempt says it: a look
/// at the clock afterwards cannot tell.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Spent {
    /// One that the connector has itself.
    Connector,
    /// A deadline that somebody else gave, which was this one. The connector that
    /// was given it can have got it from another, which gave it a part of its own.
    Deadline(Deadline),
}

#[derive(Clone, Copy)]
enum Failure {
    ConnectTimeout(Option<Spent>),
    TotalTimeout,
    Other(ErrorKind),
}
impl Failure {
    fn new(kind: ErrorKind) -> Self {
        match kind {
            ErrorKind::ConnectTimeout => Self::ConnectTimeout(None),
            ErrorKind::TotalTimeout => Self::TotalTimeout,
            _ => Self::Other(kind),
        }
    }
    fn kind(self) -> ErrorKind {
        match self {
            Self::ConnectTimeout(_) => ErrorKind::ConnectTimeout,
            Self::TotalTimeout => ErrorKind::TotalTimeout,
            Self::Other(kind) => kind,
        }
    }
    fn spent(&mut self, limit: Spent) {
        if let Self::ConnectTimeout(owner) = self {
            *owner = Some(limit);
        }
    }
    fn shared(self) -> bool {
        match self {
            Self::Other(_) => true,
            Self::ConnectTimeout(owner) => owner == Some(Spent::Connector),
            Self::TotalTimeout => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Provenance {
    Ordinary,
    ResponseRead,
}

#[derive(Clone)]
struct CallRecord {
    origin: Option<Arc<url::Origin>>,
    evidence: Evidence,
    lost: Option<Arc<Vec<Error>>>,
}
impl CallRecord {
    fn new(evidence: Evidence) -> Box<Self> {
        Box::new(Self {
            origin: None,
            evidence,
            lost: None,
        })
    }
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
    Construction(crate::ConstructionError),
    /// See [`Error::with_tls`].
    Tls(TlsPeer, tls::Error),
    /// See [`Error::told_as`].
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
    failure: Failure,
    source: Option<Cause>,
    /// It can have a cause that a signer or a verifier of the caller's gave.
    known: Option<Held<Known>>,
    connect_stage: Option<ConnectStage>,
    // Attached only for the current call. A foreign connector's context
    // cannot supply a stream, origin or lost attempts to this one.
    call: Option<Box<CallRecord>>,
    provenance: Provenance,
}
/// What the HTTP client observed while consuming the request body.
#[non_exhaustive]
pub enum RequestBodyFailure<'a> {
    Panicked,
    ImpossibleCount,
    Length(crate::BodyMismatch),
    /// Inspect explicitly. The reader's error may contain private data.
    Reader(&'a io::Error),
}

impl fmt::Debug for RequestBodyFailure<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Panicked => f.write_str("Panicked"),
            Self::ImpossibleCount => f.write_str("ImpossibleCount"),
            Self::Length(mismatch) => f.debug_tuple("Length").field(mismatch).finish(),
            Self::Reader(error) => f.debug_tuple("Reader").field(&error.kind()).finish(),
        }
    }
}

impl Error {
    /// An error that belongs to no request, until the client reports it as the
    /// failure of one.
    pub fn new(kind: ErrorKind) -> Self {
        Self {
            failure: Failure::new(kind),
            source: None,
            known: None,
            connect_stage: None,
            call: None,
            provenance: Provenance::Ordinary,
        }
    }

    /// As [`Self::new`], with a cause.
    pub fn with_source(kind: ErrorKind, source: impl StdError + Send + Sync + 'static) -> Self {
        Self::caused(kind, Arc::new(source), false)
    }

    /// As [`Self::with_source`], for a cause whose `Debug` quotes nothing that
    /// somebody else made, such as a URL, a credential or a foreign error. This
    /// error's `Debug` prints it.
    pub fn with_plain_source(
        kind: ErrorKind,
        source: impl StdError + Send + Sync + 'static,
    ) -> Self {
        Self::caused(kind, Arc::new(source), true)
    }

    fn caused(kind: ErrorKind, error: Arc<dyn StdError + Send + Sync>, plain: bool) -> Self {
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

    /// The failure of a lookup or a dial, in the phase that it belongs to: a
    /// [`Local`](ErrorKind::Local) one of this host, a
    /// [`ConnectTimeout`](ErrorKind::ConnectTimeout) if the time ran out with
    /// addresses left, and otherwise [`Connect`](ErrorKind::Connect).
    pub fn from_dial(stage: ConnectStage, error: DialError) -> Self {
        Self::with_source(ErrorKind::of_dial(&error), error).at_stage(stage)
    }

    /// What the diagnostics are to say of this error, whose source is a type that only the
    /// connector knows. Known TLS goes before it.
    #[doc(hidden)]
    pub fn told_as(mut self, failure: HttpFailure) -> Self {
        if self.tls().is_none() {
            self.known = Some(Contained::new(Arc::new(Known::Told(failure))));
        }
        self
    }

    /// Records the TLS error behind this one, and whose TLS it is. For an error
    /// with another source than the TLS stream's own, see [`Self::from_tls`].
    pub fn with_tls(mut self, peer: TlsPeer, error: tls::Error) -> Self {
        self.known = Some(Contained::new(Arc::new(Known::Tls(peer, error))));
        self
    }

    /// The same failure in this phase of establishing a connection.
    pub fn at_stage(mut self, stage: ConnectStage) -> Self {
        self.connect_stage = Some(stage);
        self
    }

    /// Says of a [`ConnectTimeout`](ErrorKind::ConnectTimeout) that a limit of the
    /// connector itself ended the attempt, or a part of that limit, and not
    /// [`Target::deadline`](crate::Target::deadline) or a part of that.
    ///
    /// The client gives such a timeout to the other requests too that waited for
    /// this attempt. Any other says nothing about them, since each has its own
    /// deadline.
    pub fn of_own_limit(mut self) -> Self {
        self.failure.spent(Spent::Connector);
        self
    }

    /// Whether it answers for the requests that waited for the same dial. What
    /// is about the time of one request does not, and neither does what may be.
    pub(crate) fn is_shared(&self) -> bool {
        self.failure.shared()
    }

    /// The total timeout is over, and this is what was found with it. It is the
    /// cause, unless it is known to be about the same `end`.
    pub(crate) fn behind_total(self, end: Deadline) -> Self {
        if matches!(self.failure,Failure::ConnectTimeout(Some(Spent::Deadline(deadline))) if deadline==end)
        {
            return Self {
                failure: Failure::TotalTimeout,
                ..self
            };
        }
        Self {
            known: self.known.clone(),
            connect_stage: self.connect_stage,
            call: self
                .call
                .as_ref()
                .map(|call| CallRecord::new(call.evidence)),
            ..Self::caused(ErrorKind::TotalTimeout, Arc::new(self), true)
        }
    }

    pub(crate) fn invalid(why: crate::InvalidRequest) -> Self {
        Self::with_source(ErrorKind::Invalid, why)
    }

    pub(crate) fn limit(limit: LimitKind) -> Self {
        Self::new(ErrorKind::Limit(limit))
    }

    /// What broke in this crate, without a caller or a peer at fault. The place is
    /// that of the call, so make it in a closure and do not pass the function.
    #[track_caller]
    pub(crate) fn invariant() -> Self {
        let site = InvariantSite(std::panic::Location::caller());
        site.report();
        Self::with_plain_source(ErrorKind::Local(LocalKind::Invariant), site)
    }

    /// As [`Self::invariant`], for a refusal by the protocol engine that nothing
    /// outside this crate can bring about. The refusal is the source.
    #[track_caller]
    pub(crate) fn invariant_from(refusal: impl StdError + Send + Sync + 'static) -> Self {
        InvariantSite(std::panic::Location::caller()).report();
        Self::with_source(ErrorKind::Local(LocalKind::Invariant), refusal)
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
            _ => Self::caused(ErrorKind::Transport, error, false),
        };
        if cut_off {
            broken.failure = Failure::Other(ErrorKind::Truncated);
        }
        broken
    }

    /// The peer said over TLS why it goes away.
    pub(crate) fn is_peer_alert(&self) -> bool {
        self.tls()
            .is_some_and(|(_, error)| error.peer_alert().is_some())
    }

    /// The upload stopped at `failure`, whose TLS is that of this connection.
    pub(crate) fn cut_short(failure: Option<&Self>) -> Self {
        let kind = ErrorKind::UploadCutShort;
        match failure {
            None => Self::new(kind),
            Some(failure) => Self {
                known: failure.known.clone(),
                ..Self::caused(kind, Arc::new(failure.clone()), true)
            },
        }
    }

    /// The reader of a request's body failed. What its error says of TLS or of a
    /// request is about another one.
    pub(crate) fn request_body(error: io::Error) -> Self {
        let mismatch = error
            .get_ref()
            .and_then(|e| e.downcast_ref::<crate::body::Missed>());
        match mismatch {
            Some(&crate::body::Missed(mismatch)) => {
                Self::with_source(ErrorKind::RequestBody, mismatch)
            }
            None => Self::with_source(ErrorKind::RequestBody, error),
        }
    }

    /// The deadline that a dial was given ended this phase.
    pub(crate) fn timeout(stage: ConnectStage, end: Deadline) -> Self {
        Self::new(ErrorKind::ConnectTimeout)
            .at_stage(stage)
            .of_deadline(end)
    }

    /// Says of a [`ConnectTimeout`](ErrorKind::ConnectTimeout) that all the time up
    /// to `end` was used up, which is
    /// [`Target::deadline`](crate::Target::deadline). A connector that gave the
    /// attempt only a part of that time must not say so.
    ///
    /// If it is the end of the total timeout as well, the request's error is
    /// [`TotalTimeout`](ErrorKind::TotalTimeout) with this one's source, and
    /// otherwise this error is the source.
    pub fn of_deadline(mut self, end: Deadline) -> Self {
        self.failure.spent(Spent::Deadline(end));
        self
    }

    /// A connector can return an error from a request of its own. In particular,
    /// routing can fail before we have a dial whose number would replace that
    /// request's connection. Only our dial or exchange can supply the evidence.
    pub(crate) fn connector_failure(mut self) -> Self {
        self.call = None;
        self.provenance = Provenance::Ordinary;
        self.timed_out_in(Some(ConnectStage::Connector))
    }

    /// Where the request was when it ran out of time, unless the error knows.
    pub(crate) fn timed_out_in(mut self, stage: Option<ConnectStage>) -> Self {
        if matches!(
            self.kind(),
            ErrorKind::ConnectTimeout | ErrorKind::TotalTimeout
        ) {
            self.connect_stage = self.connect_stage.or(stage);
        }
        self
    }

    /// A forward proxy speaks once the connection is there. The stage of an
    /// error it brings from elsewhere is not one of this request.
    pub(crate) fn connected(mut self) -> Self {
        self.connect_stage = None;
        self
    }

    pub fn kind(&self) -> ErrorKind {
        self.failure.kind()
    }

    /// Whether one of the client's own time limits ended the request. An
    /// address that the system gave up on is [`ErrorKind::Connect`] and not
    /// one of these.
    pub fn is_timeout(&self) -> bool {
        self.kind().classification().timeout
    }

    /// The failure in the words of the diagnostics. What this client judged by itself comes
    /// first, then what TLS or a dial is known to have said, and last the kind alone.
    pub(crate) fn diagnostic(&self) -> HttpFailure {
        let event = self.kind().classification().event;
        let source = self.source.as_ref().map(Cause::error);
        if !matches!(event, EventRule::Fixed(_)) {
            if let Some((peer, error)) = self.tls() {
                return tls_event(peer, TlsCause::Tls(error.diagnostic()));
            }
            if let Some(dial) = source.and_then(|source| source.downcast_ref()) {
                return DialError::diagnostic(dial);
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

    /// The dial of this connection failed with this, whatever the connector's error says of
    /// another one.
    pub(crate) fn of_dial(mut self, connection: ClientConnection) -> Self {
        let evidence = Evidence::unsent();
        self.call = Some(CallRecord::new(Evidence {
            phase: Phase::Dial(connection),
            ..evidence
        }));
        self
    }

    /// The end of the dial of this connection.
    pub(crate) fn dial_failed(&self, connection: ClientConnection) -> straumr_diagnostics::Event {
        straumr_diagnostics::Event::HttpDialFailed {
            connection,
            stage: self.connect_stage.map(ConnectStage::diagnostic),
            cause: self.diagnostic(),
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
            Known::Told(_) | Known::Construction(_) => None,
        }
    }

    /// The immediate body failure. A nested client error belongs to the reader.
    pub fn body_failure(&self) -> Option<RequestBodyFailure<'_>> {
        if self.kind() != ErrorKind::RequestBody {
            return None;
        }
        let source = self.source()?;
        if let Some(mismatch) = source.downcast_ref::<crate::BodyMismatch>() {
            return Some(RequestBodyFailure::Length(*mismatch));
        }
        let io = source.downcast_ref::<io::Error>()?;
        Some(match io.get_ref() {
            Some(e) if e.is::<crate::body::Panicked>() => RequestBodyFailure::Panicked,
            Some(e) if e.is::<crate::body::ImpossibleCount>() => {
                RequestBodyFailure::ImpossibleCount
            }
            _ => RequestBodyFailure::Reader(io),
        })
    }

    /// The original URL parse or serialization error, when construction failed.
    /// The ordinary error chain retains only the safe request rule.
    pub fn construction(&self) -> Option<&crate::ConstructionError> {
        if let Known::Construction(detail) = self.known()? {
            Some(detail)
        } else {
            None
        }
    }

    fn known(&self) -> Option<&Known> {
        self.known.as_ref().map(|known| &***known)
    }

    /// The failing hop's origin, excluding credentials, path and query. `None` for
    /// a request that could not be made: there was no hop.
    pub fn origin(&self) -> Option<&url::Origin> {
        self.call.as_ref()?.origin.as_deref()
    }

    /// The same failure without [`Self::origin`], for whoever passes it on to somebody
    /// who is not to learn where the request went. The [lost
    /// attempts](Self::lost_attempts) lose theirs too, and so does an error of this type
    /// that is the direct [`source`](std::error::Error::source), as a total timeout
    /// has it. What somebody else wrapped or wrote into a cause stays as it is.
    pub fn without_origin(mut self) -> Self {
        if let Some(call) = &mut self.call {
            call.origin = None;
        }
        if let Some(cause) = &mut self.source
            && let Some(inner) = cause.error().downcast_ref::<Self>()
        {
            cause.error = Contained::new(Arc::new(inner.clone().without_origin()));
        }
        if let Some(lost) = self.call.as_mut().and_then(|call| call.lost.as_mut()) {
            *lost = Arc::new(lost.iter().cloned().map(Self::without_origin).collect());
        }
        self
    }

    /// The HTTP/2 stream, once assigned. HTTP/1 has no stream identifier.
    pub fn stream(&self) -> Option<StreamId> {
        match self.call.as_ref()?.evidence.phase {
            Phase::Begun { stream, .. } => stream,
            _ => None,
        }
    }

    /// What this request is known to have come to replaces whatever the error
    /// says of another one: it can be the error of any request, handed in by a
    /// connector or a forward proxy. Only the connection whose dial it failed with stays, if it
    /// got no connection.
    pub(crate) fn of(
        mut self,
        origin: &Arc<url::Origin>,
        evidence: Evidence,
        lost: Option<Arc<Vec<Self>>>,
    ) -> Self {
        let mut evidence = evidence;
        if matches!(evidence.phase, Phase::Unsent)
            && let Some(Phase::Dial(connection)) = self.call.as_ref().map(|c| c.evidence.phase)
        {
            evidence.phase = Phase::Dial(connection);
        }
        self.call = Some(Box::new(CallRecord {
            origin: Some(Arc::clone(origin)),
            evidence,
            lost,
        }));
        self
    }

    /// How much of the request was sent that this error is about.
    ///
    /// Every error has it that comes from sending a request, from a
    /// [`Response`](crate::Response), or from making a request: from the methods of
    /// [`Request`](crate::Request) and [`Multipart`](crate::Multipart) and those
    /// functions in [`resume`](crate::resume) that return one. Of a request that
    /// could not be made it is [`Dispatch::NotSent`].
    ///
    /// `None` is an error about no request that is known. It says neither that one
    /// was sent nor that none was, so do not take it for `NotSent`. The settings of
    /// a client have it, what reads a server's answer in `resume`,
    /// [`Self::new`], and an [`io::Error`] from elsewhere that `?` made into this
    /// type, such as from the file that a response was copied to: that request was
    /// answered.
    ///
    /// After a redirect this is the furthest that any request of the call came,
    /// at least [`Dispatch::MaybeSent`], since the first one was answered. A
    /// complete request can still have been refused: see [`Self::unprocessed`]. The
    /// [attempts that were lost](Self::lost_attempts) count too.
    pub fn dispatch(&self) -> Option<Dispatch> {
        self.call.as_ref().map(|known| known.evidence.dispatch)
    }

    /// Whether it is certain that nobody acted on the HTTP request: it could not be
    /// made, nothing of it was sent, or an HTTP/2 server gave its word that it did
    /// nothing with it. Never after a response of any kind, an interim one included, and so
    /// never after a redirect. False also means that it is not known.
    ///
    /// This speaks of the HTTP request only. A lookup, a `CONNECT` or a login
    /// at a proxy may have gone before it, and the reader of its body may have
    /// been read from. Whether the request would do better a second time is
    /// another question.
    ///
    /// It is about one request, or one call to send with its redirects. If an
    /// operation has several, and a later one could not be made, that says nothing
    /// about those before it. If the client [made the request again](crate::Replay), it
    /// is true only if it is certain of every attempt.
    pub fn unprocessed(&self) -> bool {
        self.call
            .as_ref()
            .is_some_and(|known| known.evidence.unprocessed)
    }

    /// Whether an earlier request had begun on the connection when this one did. `None`
    /// if it never began on one, which it can also have been given from the pool, or if
    /// that is not known. After a lost attempt this is about the last one.
    ///
    /// `Some(true)` does not say that the server had closed the connection before the
    /// request came. A [`Truncated`](ErrorKind::Truncated) request can have been
    /// answered in part, up to a piece of the response's head, which no error tells of a
    /// connection that had been used before.
    /// [`Replay::StaleConnection`](crate::Replay::StaleConnection) does make that
    /// difference. For a new connection there is [`Self::connection_ended_without_input`].
    pub fn connection_reused(&self) -> Option<bool> {
        self.call.as_ref()?.evidence.reused()
    }

    /// Whether the connection of the request is known to have ended without having given HTTP
    /// anything: no answer to any request on it, no part of one, no frame of HTTP/2 and nothing
    /// that came unasked. A request that had not begun there can have this as well. It says that
    /// an address takes connections, and not that there is an HTTP server.
    ///
    /// False also means that it is not known. It is what had been settled when the request was done
    /// with the connection, so it is false for one that ran out of time, was refused while the client
    /// still looked for an answer, or failed with a write after which nothing more could be read,
    /// not even the end.
    ///
    /// It is about the stream of the [`Transport`](crate::Transport) alone. The TLS that this runs,
    /// or a proxy on the way, has said something before. Over TLS only an end that the peer has
    /// announced counts, and a connection that breaks does not. Of a connector that does not say in
    /// [`Transport::tls_peer`](crate::Transport::tls_peer) that it runs TLS, or whose stream has other
    /// errors than a socket, see [`Transport::io`](crate::Transport::io). After a redirect or a lost
    /// attempt it is about the last request.
    pub fn connection_ended_without_input(&self) -> bool {
        self.call
            .as_ref()
            .is_some_and(|known| known.evidence.ended_without_input)
    }

    /// The last `GOAWAY` that is known to have come on the HTTP/2 connection of the
    /// request before the request was over there: its code, and the highest stream
    /// that the peer may have acted on. A request that was still waiting to begin has
    /// it as well.
    ///
    /// A server that ends a connection for an error usually says so in this way and
    /// closes, and [`Self::source`](std::error::Error::source) has only what the
    /// close looked like from here. But it is a fact of the connection and not a
    /// verdict: the failure need not have come of it, and one with
    /// [`NO_ERROR`](h2::ErrorCode::NO_ERROR) announces an ordinary end. `None` also
    /// means that it is not known. After a redirect it is about the last request.
    pub fn peer_goaway(&self) -> Option<PeerGoAway> {
        self.call.as_ref()?.evidence.goaway
    }

    /// The connection that the request was given a place on, whether or not it
    /// began there, or the one whose dial it failed with, its own or another request's that it
    /// waited for. The diagnostic events about that connection have the same, and no other
    /// connection of the process has its number. `None` if there was none, or if that is not
    /// known. After a redirect it is that of the last request.
    pub fn connection(&self) -> Option<ClientConnection> {
        self.call.as_ref()?.evidence.connection()
    }

    /// Whether an earlier hop already returned a redirect that was followed.
    pub fn redirected(&self) -> bool {
        self.call
            .as_ref()
            .is_some_and(|known| known.evidence.redirected)
    }

    /// The failures behind which this client made a request of the call again, for
    /// [`Replay::StaleConnection`](crate::Replay::StaleConnection): one at most for the
    /// request and for every redirect that was followed, in that order. This error is
    /// not among them. Each speaks of its own attempt alone, so its
    /// [`unprocessed`](Self::unprocessed) says whether the server can have acted on that
    /// one. An attempt is here once the client has decided to make the next, also if
    /// that then got no connection.
    pub fn lost_attempts(&self) -> &[Self] {
        self.call
            .as_ref()
            .and_then(|call| call.lost.as_deref())
            .map_or(&[], Vec::as_slice)
    }
}

#[test]
fn debug_bounds_lost_attempts() {
    let mut error = Error::new(ErrorKind::ConnectionClosed);
    error.call = Some(Box::new(CallRecord {
        origin: None,
        evidence: Evidence::unsent(),
        lost: Some(Arc::new(vec![error.clone(); 1000])),
    }));
    assert_eq!(error.lost_attempts().len(), 1000);
    for text in [format!("{error:?}"), format!("{error:#?}")] {
        assert!(text.len() < 512 && text.contains("996"));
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
        if let Some(call) = &self.call {
            let evidence = &call.evidence;
            out.field("evidence", evidence);
        }
        if let Some(lost) = self.call.as_ref().and_then(|call| call.lost.as_ref()) {
            let attempts = lost.iter().take(4).map(|error| error.kind());
            out.field(
                "lost_attempts",
                &std::fmt::from_fn(|f| f.debug_list().entries(attempts.clone()).finish()),
            );
            out.field("omitted_attempts", &lost.len().saturating_sub(4));
        }
        if let Some(cause) = &self.source {
            let error = cause.error();
            if cause.plain {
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
            Self::Local(LocalKind::Task) => "the task that drives the connection is gone",
            Self::Local(LocalKind::Socket) => "this host could not set up a connection",
            Self::Local(LocalKind::DecoderAllocation) => {
                "the decoder of the body could not allocate memory"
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
        // Where the kind says that the connection ended, which can have come of it.
        match (self.kind(), self.peer_goaway()) {
            (
                ErrorKind::ConnectionClosed
                | ErrorKind::Transport
                | ErrorKind::Truncated
                | ErrorKind::OriginTls
                | ErrorKind::ProxyTls
                | ErrorKind::PingTimeout,
                Some(PeerGoAway { code, .. }),
            ) => write!(f, "; the peer sent GOAWAY ({code}) on the connection"),
            _ => Ok(()),
        }
    }
}

/// Where an invariant was found broken.
pub(crate) struct InvariantSite(&'static std::panic::Location<'static>);

fn source_name(path: &'static str) -> &'static str {
    path.rsplit(['/', '\\']).next().unwrap_or_default()
}

#[test]
fn invariant_site_omits_build_directories() {
    for path in [
        "src/file.rs",
        "/home/person/src/file.rs",
        r"C:\person\src\file.rs",
        "file.rs",
    ] {
        assert_eq!(source_name(path), "file.rs");
    }
}

impl fmt::Debug for InvariantSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl InvariantSite {
    fn report(&self) {
        straumr_diagnostics::report!(straumr_diagnostics::Event::HttpInvariant {
            file: source_name(self.0.file()),
            line: self.0.line(),
        });
    }
}

impl fmt::Display for InvariantSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invariant failed at {}:{}:{}",
            source_name(self.0.file()),
            self.0.line(),
            self.0.column()
        )
    }
}

impl StdError for InvariantSite where Self: Send + Sync + 'static {}

impl StdError for Error
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(self.source.as_ref()?.error())
    }
}

/// With this error as the payload. `From` in the other direction does not get it back:
/// it does so only with a payload that a [`Response`](crate::Response) gave as a reader.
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
            let source = error.source.as_ref()?.error();
            let dial = source.downcast_ref::<DialError>().and_then(DialError::io);
            Some(dial.or_else(|| source.downcast_ref())?.kind())
        };
        let kind = error.kind().classification().terminal.unwrap_or_else(|| {
            match below().unwrap_or(Io::Other) {
                Io::TimedOut | Io::WouldBlock | Io::Interrupted => Io::ConnectionAborted,
                kind => kind,
            }
        });
        Self::new(kind, error)
    }
}

impl Error {
    /// The failure of a response as a reader, which `?` gets back from this.
    pub(crate) fn into_read(self) -> io::Error {
        let mut error = io::Error::from(self);
        let payload = error.get_mut().and_then(|e| e.downcast_mut::<Self>());
        if let Some(error) = payload {
            error.provenance = Provenance::ResponseRead;
        }
        error
    }

    /// What the reader below a response gave, whose errors are all of the client's
    /// own making and about this very exchange.
    pub(crate) fn from_body(error: io::Error) -> Self {
        Self::recover(error, |_| true)
    }

    fn recover(error: io::Error, ours: impl FnOnce(&Self) -> bool) -> Self {
        let payload = error.get_ref().and_then(|e| e.downcast_ref::<Self>());
        match payload.filter(|error| ours(error)) {
            Some(own) => Self {
                provenance: Provenance::Ordinary,
                ..own.clone()
            },
            None => Self::with_source(ErrorKind::Io, error),
        }
    }
}

/// Gives back the error of a [`Response`](crate::Response) that failed as a reader,
/// from the `io::Error` that it gave. Anything else says nothing about the request that
/// was answered: it becomes [`ErrorKind::Io`], with the `io::Error` as its source.
///
/// So does an `io::Error` that somebody else made of an [`Error`], perhaps the writer
/// that a response was copied to, of the failure of a request of its own. That includes
/// one made of what [`Response::chunk`](crate::Response::chunk) or
/// [`Response::bytes_stream`](crate::Response::bytes_stream) gave.
///
/// It cannot tell two responses apart. If the writer reads another one and passes on
/// what that gave, or puts its payload into an `io::Error` of its own, the error is
/// about the request of that other one, which its [`origin`](Error::origin) names. To
/// know for certain which side failed, read with
/// [`Response::chunk_into`](crate::Response::chunk_into), which gives an [`Error`], and
/// write what it read yourself.
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::recover(e, |error| error.provenance == Provenance::ResponseRead)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests;
