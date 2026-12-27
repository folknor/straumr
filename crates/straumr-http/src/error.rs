use crate::{SocksReply, StatusCode, socket::DialError, tls::TlsPeer};
use std::{error::Error as StdError, fmt, io, sync::Arc};
use straumr_base::{Shown, panics::Contained};
use straumr_diagnostics::{HttpDialStage, HttpFailure, TlsCause};
use straumr_http_core::h2::{self, conn::PeerGoAway, frame::StreamId};
use straumr_time::Deadline;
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
    /// If the source is a `ConnError`, a field block was too large before it was
    /// decoded. That ends the connection, for requests it had nothing to do with
    /// too.
    ResponseHeaderList,
    /// [`Config::wire_limit`](crate::Config::wire_limit).
    WireBody,
    /// The zstd window exceeds 16 MiB.
    DecoderWindow,
    /// [`Config::body_limit`](crate::Config::body_limit) or
    /// [`Request::decoded_limit`](crate::Request::decoded_limit).
    DecodedBody,
    /// [`ClientLimits::buffered_body`](crate::ClientLimits::buffered_body).
    BufferedBody,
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
    /// The zstd decoder could not allocate memory.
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
    /// There was no place for the request.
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

    /// The kind of a TLS stream's `error` in the handshake or later, by whose TLS
    /// it is. For a connector whose error has another source than this one:
    /// otherwise [`Error::from_tls`] does it all.
    pub fn of_tls(peer: TlsPeer, error: &io::Error) -> Self {
        let certificate = tls::Error::of(error).is_some_and(|e| e.certificate().is_some());
        match (peer, certificate) {
            (TlsPeer::Origin, true) => Self::OriginCertificate,
            (TlsPeer::Origin, false) => Self::OriginTls,
            (TlsPeer::Proxy, true) => Self::ProxyCertificate,
            (TlsPeer::Proxy, false) => Self::ProxyTls,
            // To find a proxy is a part of using one.
            (TlsPeer::PacServer, _) => Self::Proxy,
        }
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

/// What is known of the request that an error is about. The client makes it from
/// what it recorded of that very exchange, and [`Unbuilt`] for a request that
/// never got to a client.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Evidence {
    /// The number of the connection. Zero for none.
    pub connection: u64,
    pub dispatch: Dispatch,
    pub unprocessed: bool,
    pub reused: Option<bool>,
    pub redirected: bool,
    pub goaway: Option<PeerGoAway>,
}

/// Why a request could not be made. Only what makes one gives this. It becomes an
/// [`Error`] that says that nothing was sent, which no error that exists already
/// can be turned into: that one could be about a request that was.
pub(crate) enum Unbuilt {
    Invalid(crate::InvalidRequest),
    /// A header map cannot hold the field.
    HeaderMap,
    /// There was no random boundary for a multipart form.
    Random(straumr_crypto::rng::RngError),
}
impl From<Unbuilt> for Error {
    fn from(why: Unbuilt) -> Self {
        let error = match why {
            Unbuilt::Invalid(why) => Self::invalid(why),
            Unbuilt::HeaderMap => Self::limit(LimitKind::HeaderMap),
            Unbuilt::Random(e) => Self::with_source(ErrorKind::Local(LocalKind::Random), e),
        };
        // As of a call that failed before it had a connection.
        let (_, evidence) = crate::session::Progress::evidence(None, &[]);
        Self {
            evidence: Some(evidence),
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
    kind: ErrorKind,
    source: Option<Cause>,
    /// It can have a cause that a signer or a verifier of the caller's gave.
    known: Option<Held<Known>>,
    origin: Option<Arc<url::Origin>>,
    stream: Option<StreamId>,
    connect_stage: Option<ConnectStage>,
    /// Whose limit ended the attempt, if that is known. Only for a connect
    /// timeout.
    limit: Option<Spent>,
    evidence: Option<Evidence>,
    /// What became of earlier attempts at the same requests. `None` for none.
    lost: Option<Arc<Vec<Self>>>,
    /// A response gives it as a reader, in an `io::Error`. Only [`Self::into_read`]
    /// says so, and only of the copy that is the payload there.
    read: bool,
}
impl Error {
    /// An error that belongs to no request, until the client reports it as the
    /// failure of one.
    pub fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            source: None,
            known: None,
            origin: None,
            stream: None,
            connect_stage: None,
            limit: None,
            evidence: None,
            lost: None,
            read: false,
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
        let kind = ErrorKind::of_tls(peer, &error);
        let known = tls::Error::of(&error).cloned();
        let failure = Self::caused(kind, error, false);
        match known {
            Some(known) => failure.with_tls(peer, known),
            None => failure,
        }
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
        self.limit = Some(Spent::Connector);
        self
    }

    /// Whether it answers for the requests that waited for the same dial. What
    /// is about the time of one request does not, and neither does what may be.
    pub(crate) fn is_shared(&self) -> bool {
        match self.kind {
            ErrorKind::TotalTimeout => false,
            ErrorKind::ConnectTimeout => self.limit == Some(Spent::Connector),
            _ => true,
        }
    }

    /// The total timeout is over, and this is what was found with it. It is the
    /// cause, unless it is known to be about the same `end`.
    pub(crate) fn behind_total(self, end: Deadline) -> Self {
        if self.kind == ErrorKind::ConnectTimeout && self.limit == Some(Spent::Deadline(end)) {
            return Self {
                kind: ErrorKind::TotalTimeout,
                ..self
            };
        }
        Self {
            known: self.known.clone(),
            connect_stage: self.connect_stage,
            evidence: self.evidence,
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
            broken.kind = ErrorKind::Truncated;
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
        self.limit = Some(Spent::Deadline(end));
        self
    }

    /// A timeout of a connector that does not say where.
    pub(crate) fn connector_failure(self) -> Self {
        self.timed_out_in(Some(ConnectStage::Connector))
    }

    /// Where the request was when it ran out of time, unless the error knows.
    pub(crate) fn timed_out_in(mut self, stage: Option<ConnectStage>) -> Self {
        if matches!(
            self.kind,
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
        self.kind
    }

    /// Whether one of the client's own time limits ended the request. An
    /// address that the system gave up on is [`ErrorKind::Connect`] and not
    /// one of these.
    pub fn is_timeout(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::ConnectTimeout
                | ErrorKind::HeadTimeout
                | ErrorKind::IdleTimeout
                | ErrorKind::TotalTimeout
                | ErrorKind::PingTimeout
        )
    }

    /// The failure in the words of the diagnostics. What this client judged by itself comes
    /// first, then what TLS or a dial is known to have said, and last the kind alone.
    pub(crate) fn diagnostic(&self) -> HttpFailure {
        use ErrorKind as Kind;
        match self.kind {
            Kind::Limit(_) => return HttpFailure::Limit,
            Kind::Truncated => return HttpFailure::Truncated,
            Kind::TotalTimeout => return HttpFailure::Timeout,
            Kind::TlsSetup => return HttpFailure::TlsSetup,
            _ => {}
        }
        if let Some((peer, error)) = self.tls() {
            let cause = TlsCause::Tls(error.diagnostic());
            return match peer {
                TlsPeer::Origin => HttpFailure::OriginTls(cause),
                TlsPeer::Proxy => HttpFailure::ProxyTls(cause),
                TlsPeer::PacServer => HttpFailure::PacTls(cause),
            };
        }
        let source = self.source.as_ref().map(Cause::error);
        if let Some(dial) = source.and_then(|source| source.downcast_ref()) {
            return DialError::diagnostic(dial);
        }
        if let Some(Known::Told(told)) = self.known() {
            return *told;
        }
        let io = source.and_then(|source| source.downcast_ref::<io::Error>());
        let under_tls = || io.map_or(TlsCause::Unknown, straumr_tls::failure_cause);
        let kind = io.map(io::Error::kind);
        match self.kind {
            Kind::Limit(_) => HttpFailure::Limit,
            Kind::Truncated => HttpFailure::Truncated,
            Kind::TlsSetup => HttpFailure::TlsSetup,
            Kind::Local(_) => HttpFailure::Local(kind),
            Kind::OriginCertificate | Kind::OriginTls => HttpFailure::OriginTls(under_tls()),
            Kind::ProxyCertificate | Kind::ProxyTls => HttpFailure::ProxyTls(under_tls()),
            Kind::Proxy
            | Kind::ProxyAuthenticationRequired
            | Kind::ProxyAuthenticationRejected
            | Kind::ProxyRefused(_)
            | Kind::Socks(_) => HttpFailure::Proxy,
            Kind::ConnectTimeout | Kind::IdleTimeout | Kind::TotalTimeout | Kind::HeadTimeout => {
                HttpFailure::Timeout
            }
            Kind::PingTimeout => HttpFailure::PingTimeout,
            Kind::Connect | Kind::ConnectionClosed | Kind::Transport | Kind::Io => {
                HttpFailure::Transport(kind)
            }
            Kind::Protocol => HttpFailure::Protocol,
            Kind::Reset(_) => HttpFailure::Reset,
            Kind::GoAway(_) => HttpFailure::GoAway,
            Kind::Invalid
            | Kind::PoolFull(_)
            | Kind::RequestBody
            | Kind::UploadCutShort
            | Kind::Decode
            | Kind::Resume
            | Kind::Json => HttpFailure::Request,
        }
    }

    /// The dial of the connection with this number failed with this, whatever the connector's
    /// error says of another one.
    pub(crate) fn of_dial(mut self, connection: u64) -> Self {
        let (_, evidence) = crate::session::Progress::evidence(None, &[]);
        self.evidence = Some(Evidence {
            connection,
            ..evidence
        });
        self
    }

    /// See [`Self::of_dial`]. Zero for none.
    pub(crate) fn dial(&self) -> u64 {
        self.evidence.map_or(0, |known| known.connection)
    }

    /// The end of that dial.
    pub(crate) fn dial_failed(&self) -> straumr_diagnostics::Event {
        straumr_diagnostics::Event::HttpDialFailed {
            connection: self.dial(),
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
            Known::Told(_) => None,
        }
    }

    fn known(&self) -> Option<&Known> {
        self.known.as_ref().map(|known| &***known)
    }

    /// The failing hop's origin, excluding credentials, path and query. `None` for
    /// a request that could not be made: there was no hop.
    pub fn origin(&self) -> Option<&url::Origin> {
        self.origin.as_deref()
    }

    /// The same failure without [`Self::origin`], for whoever passes it on to somebody
    /// who is not to learn where the request went. The [lost
    /// attempts](Self::lost_attempts) lose theirs too, and so does an error of this type
    /// that is the direct [`source`](std::error::Error::source), as a total timeout
    /// has it. What somebody else wrapped or wrote into a cause stays as it is.
    pub fn without_origin(mut self) -> Self {
        self.origin = None;
        if let Some(cause) = &mut self.source
            && let Some(inner) = cause.error().downcast_ref::<Self>()
        {
            cause.error = Contained::new(Arc::new(inner.clone().without_origin()));
        }
        if let Some(lost) = &mut self.lost {
            *lost = Arc::new(lost.iter().cloned().map(Self::without_origin).collect());
        }
        self
    }

    /// The HTTP/2 stream, once assigned. HTTP/1 has no stream identifier.
    pub fn stream(&self) -> Option<StreamId> {
        self.stream
    }

    /// What this request is known to have come to replaces whatever the error
    /// says of another one: it can be the error of any request, handed in by a
    /// connector or a forward proxy. Only the number of the dial that it failed with stays, if it
    /// got no connection.
    pub(crate) fn of(
        mut self,
        origin: &Arc<url::Origin>,
        stream: Option<StreamId>,
        evidence: Evidence,
        lost: &[Self],
    ) -> Self {
        self.origin = Some(Arc::clone(origin));
        self.stream = stream;
        let connection = match evidence.connection {
            0 => self.dial(),
            given => given,
        };
        self.evidence = Some(Evidence {
            connection,
            ..evidence
        });
        self.lost = (!lost.is_empty()).then(|| Arc::new(lost.to_vec()));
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
        self.evidence.map(|known| known.dispatch)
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
        self.evidence.is_some_and(|known| known.unprocessed)
    }

    /// Whether an earlier request had begun on the connection when this one did. `None`
    /// if it never began on one, which it can also have been given from the pool, or if
    /// that is not known. After a lost attempt this is about the last one.
    ///
    /// `Some(true)` does not say that the server had closed the connection before the
    /// request came. A [`Truncated`](ErrorKind::Truncated) request can have been
    /// answered in part, up to a piece of the response's head, which no error tells.
    /// [`Replay::StaleConnection`](crate::Replay::StaleConnection) does make that
    /// difference.
    pub fn connection_reused(&self) -> Option<bool> {
        self.evidence?.reused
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
        self.evidence?.goaway
    }

    /// The number of the connection that the request was given a place on, whether or not it
    /// began there, or of the one whose dial it failed with, its own or another request's that it
    /// waited for. The diagnostic events about that connection have the same, and no other
    /// connection of the process does. `None` if there was none, or if that is not known.
    /// After a redirect it is about the last request.
    pub fn connection(&self) -> Option<u64> {
        let connection = self.dial();
        (connection != 0).then_some(connection)
    }

    /// Whether an earlier hop already returned a redirect that was followed.
    pub fn redirected(&self) -> bool {
        self.evidence.is_some_and(|known| known.redirected)
    }

    /// The failures behind which this client made a request of the call again, for
    /// [`Replay::StaleConnection`](crate::Replay::StaleConnection): one at most for the
    /// request and for every redirect that was followed, in that order. This error is
    /// not among them. Each speaks of its own attempt alone, so its
    /// [`unprocessed`](Self::unprocessed) says whether the server can have acted on that
    /// one. An attempt is here once the client has decided to make the next, also if
    /// that then got no connection.
    pub fn lost_attempts(&self) -> &[Self] {
        self.lost.as_deref().map_or(&[], Vec::as_slice)
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = f.debug_struct("Error");
        out.field("kind", &self.kind);
        if let Some(stage) = &self.connect_stage {
            out.field("connect_stage", stage);
        }
        if let Some(tls) = &self.tls() {
            out.field("tls", tls);
        }
        if let Some(stream) = &self.stream {
            out.field("stream", stream);
        }
        if let Some(evidence) = &self.evidence {
            out.field("evidence", evidence);
        }
        if let Some(lost) = &self.lost {
            out.field("lost_attempts", lost);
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
            Self::ResponseHeaderList => {
                "the header fields of an HTTP/2 response are over the limit"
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
                "the zstd decoder could not allocate memory"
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
        self.kind.fmt(f)?;
        match (self.kind, self.connect_stage) {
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
        match (self.kind, self.peer_goaway()) {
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
#[derive(Debug)]
pub(crate) struct InvariantSite(&'static std::panic::Location<'static>);

impl InvariantSite {
    fn report(&self) {
        straumr_diagnostics::report!(straumr_diagnostics::Event::HttpInvariant {
            file: self.0.file(),
            line: self.0.line(),
        });
    }
}

impl fmt::Display for InvariantSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invariant failed at {}", self.0)
    }
}

impl StdError for InvariantSite {}

impl StdError for Error {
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
        error.read = false;
        let below = || {
            let source = error.source.as_ref()?.error();
            let dial = source.downcast_ref::<DialError>().and_then(DialError::io);
            Some(dial.or_else(|| source.downcast_ref())?.kind())
        };
        let kind = match error.kind {
            ErrorKind::Truncated => Io::UnexpectedEof,
            ErrorKind::Invalid | ErrorKind::TlsSetup => Io::InvalidInput,
            ErrorKind::Limit(_) | ErrorKind::PoolFull(_) => Io::QuotaExceeded,
            ErrorKind::Protocol | ErrorKind::Decode | ErrorKind::Json | ErrorKind::Resume => {
                Io::InvalidData
            }
            ErrorKind::Reset(_) => Io::ConnectionReset,
            ErrorKind::ConnectionClosed
            | ErrorKind::GoAway(_)
            | ErrorKind::ConnectTimeout
            | ErrorKind::HeadTimeout
            | ErrorKind::IdleTimeout
            | ErrorKind::TotalTimeout
            | ErrorKind::PingTimeout => Io::ConnectionAborted,
            ErrorKind::Transport
            | ErrorKind::Connect
            | ErrorKind::Local(LocalKind::Socket)
            | ErrorKind::OriginTls
            | ErrorKind::OriginCertificate
            | ErrorKind::ProxyTls
            | ErrorKind::ProxyCertificate
            | ErrorKind::Io => match below().unwrap_or(Io::Other) {
                Io::TimedOut | Io::WouldBlock | Io::Interrupted => Io::ConnectionAborted,
                kind => kind,
            },
            _ => Io::Other,
        };
        Self::new(kind, error)
    }
}

impl Error {
    /// The failure of a response as a reader, which `?` gets back from this.
    pub(crate) fn into_read(self) -> io::Error {
        let mut error = io::Error::from(self);
        let payload = error.get_mut().and_then(|e| e.downcast_mut::<Self>());
        if let Some(error) = payload {
            error.read = true;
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
                read: false,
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
        Self::recover(e, |error| error.read)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_tls::tls::{
        AlertDescription as Alert, CertificateReason as Reason, Error as TlsError,
        VerifierUnavailable,
    };

    /// The payload of its panic can do the same, and stays here too.
    #[test]
    fn a_cause_that_panics_when_it_is_dropped_costs_nobody_anything() {
        #[derive(Debug)]
        struct Bomb(usize);
        impl fmt::Display for Bomb {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bomb")
            }
        }
        impl StdError for Bomb {}
        impl Drop for Bomb {
            fn drop(&mut self) {
                if let Some(left) = self.0.checked_sub(1) {
                    std::panic::panic_any(Self(left));
                }
            }
        }
        for panics in 0..4 {
            drop(Error::with_source(ErrorKind::Connect, Bomb(panics)));
            // The TLS error is there twice, or only beside the source.
            let failed = || TlsError::from(tls::SignerFailure::new(Bomb(panics)));
            drop(Error::from_tls(
                crate::TlsPeer::Origin,
                io::Error::other(failed()),
            ));
            drop(Error::new(ErrorKind::OriginTls).with_tls(crate::TlsPeer::Origin, failed()));
        }
    }

    #[test]
    fn a_foreign_error_says_nothing_about_a_request() {
        let sink = Error::from(io::Error::from(io::ErrorKind::BrokenPipe));
        assert_eq!(sink.kind(), ErrorKind::Io);
        for error in [sink, Error::new(ErrorKind::Resume)] {
            assert_eq!(error.dispatch(), None);
            assert_eq!(error.connection_reused(), None);
            assert!(!error.unprocessed() && !error.redirected());
        }
        let known = |dispatch, unprocessed| {
            let known = Evidence {
                connection: 1,
                dispatch,
                unprocessed,
                reused: Some(true),
                redirected: false,
                goaway: None,
            };
            let origin = Arc::new(url::Origin::new_opaque());
            Error::new(ErrorKind::PingTimeout).of(&origin, None, known, &[])
        };
        // An early answer can end a request of which nothing had gone.
        for dispatch in [Dispatch::NotSent, Dispatch::MaybeSent, Dispatch::Sent] {
            let ours = Error::from(known(dispatch, false).into_read());
            assert_eq!(ours.kind(), ErrorKind::PingTimeout);
            assert_eq!(ours.dispatch(), Some(dispatch));
            // What a response gave is not that any more once somebody has made
            // another `io::Error` of it.
            for unprocessed in [false, true] {
                let error = Error::from(known(dispatch, unprocessed).into_read());
                let other = Error::from(io::Error::from(error));
                assert_eq!(other.kind(), ErrorKind::Io);
                assert_eq!(other.dispatch(), None);
                assert!(!other.unprocessed() && other.origin().is_none());
                let io = other.source().unwrap().downcast_ref::<io::Error>().unwrap();
                let kept = io.get_ref().unwrap().downcast_ref::<Error>().unwrap();
                assert_eq!(kept.kind(), ErrorKind::PingTimeout);
                assert_eq!(kept.dispatch(), Some(dispatch));
                assert_eq!(kept.unprocessed(), unprocessed);
            }
        }
    }

    /// Only what ended a connection is said with it, and it is no part of a cause.
    #[test]
    fn a_goaway_is_told_beside_the_cause() {
        use straumr_http_core::h2::conn::ClientConn;
        let mut conn = ClientConn::new(h2::conn::Config::new());
        conn.feed(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        conn.feed(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 11]);
        while conn.poll().unwrap().is_some() {}
        let goaway = conn.peer_goaway();
        let origin = Arc::new(url::Origin::new_opaque());
        for (kind, said) in [(ErrorKind::Transport, true), (ErrorKind::Decode, false)] {
            let known = Evidence {
                connection: 1,
                dispatch: Dispatch::Sent,
                unprocessed: false,
                reused: None,
                redirected: false,
                goaway,
            };
            let reset = io::Error::from(io::ErrorKind::ConnectionReset);
            let error = Error::with_source(kind, reset).of(&origin, None, known, &[]);
            let code = error.peer_goaway().map(|goaway| goaway.code);
            assert_eq!(code, Some(h2::ErrorCode::ENHANCE_YOUR_CALM));
            assert_eq!(error.to_string().contains("ENHANCE_YOUR_CALM"), said);
            assert!(error.source().unwrap().is::<io::Error>());
        }
    }

    /// Every way for a request not to be made, and beside it the same kinds from
    /// where a request may have been sent.
    #[test]
    fn a_request_that_could_not_be_made_was_not_sent() {
        use crate::{Body, InvalidRequest as Why, Multipart, Request, resume};
        struct Unserialisable;
        impl serde::Serialize for Unserialisable {
            fn serialize<S: serde::Serializer>(
                &self,
                _: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("no"))
            }
        }
        const URL: &str = "https://a.test/";
        let get = || Request::get(URL).unwrap();
        let full = || {
            let mut request = get();
            for n in 0.. {
                match request.header(&format!("x-{n}"), "") {
                    Ok(more) => request = more,
                    Err(error) => return error,
                }
            }
            unreachable!()
        };
        let form = Multipart::new;
        let invalid = |result: Result<Request>, why| (result.err().unwrap(), Some(why));
        let part = |form: Multipart, why| invalid(get().multipart(form), why);
        for (error, why) in [
            invalid(Request::new(http::Method::PUT, "a"), Why::Url),
            invalid(Request::get("https://["), Why::Url),
            invalid(get().header("a b", ""), Why::HeaderName),
            invalid(get().header("a", "\n"), Why::HeaderValue),
            invalid(get().bearer("\n"), Why::HeaderValue),
            invalid(get().basic("a:b", ""), Why::BasicCredentials),
            invalid(get().query(&Unserialisable), Why::Query),
            invalid(get().json(&Unserialisable), Why::Json),
            invalid(get().form(&Unserialisable), Why::Form),
            invalid(get().range(2, Some(1)), Why::Range),
            part(form().text("\n", ""), Why::PartName),
            part(
                form().part("a", Some("\n"), "a/b", Body::empty()),
                Why::PartName,
            ),
            part(form().part("a", None, "\n", Body::empty()), Why::PartType),
            // The first of two, behind a part that is in order.
            part(
                form()
                    .text("a", "b")
                    .part("a", None, "\n", Body::empty())
                    .text("\n", ""),
                Why::PartType,
            ),
            invalid(resume::download("a", 0, "\"e\""), Why::Url),
            invalid(resume::download(URL, 0, "e"), Why::EntityTag),
            invalid(
                resume::download_sized(URL, 1, "\"e\"", 1),
                Why::ResumeOffset,
            ),
            invalid(resume::upload(URL, 0, 1, Body::empty()), Why::UploadChunk),
            invalid(resume::upload("a", 0, 1, Body::bytes(*b"b")), Why::Url),
            invalid(resume::probe("a", 1), Why::Url),
            (full(), None),
            (get().header(&"a".repeat(1 << 16), "").err().unwrap(), None),
            // The system does not fail to order.
            (
                Unbuilt::Random(straumr_crypto::rng::RngError::Unavailable).into(),
                None,
            ),
        ] {
            assert_eq!(error.dispatch(), Some(Dispatch::NotSent), "{error:?}");
            assert!(error.unprocessed() && !error.redirected());
            assert_eq!(error.connection_reused(), None);
            assert!(error.origin().is_none() && error.stream().is_none());
            let source = error.source().and_then(|e| e.downcast_ref::<Why>());
            assert_eq!(source, why.as_ref());
        }
        assert_eq!(full().kind(), ErrorKind::Limit(LimitKind::HeaderMap));

        let answer = resume::next_expected(&serde_json::Value::Null, 1).unwrap_err();
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::RANGE, http::HeaderValue::from_static("x"));
        let mut config = crate::Config::default();
        config.limits.origins = 0;
        for error in [
            answer,
            resume::acknowledged(&headers, 1).unwrap_err(),
            config.validate().unwrap_err(),
            // As a connector or a response gives them, until the client knows better.
            Error::invalid(Why::Scheme),
            Error::limit(LimitKind::HeaderMap),
        ] {
            assert_eq!(error.dispatch(), None, "{error:?}");
            assert!(!error.unprocessed());
        }
    }

    #[test]
    fn a_tls_failure_is_named_by_its_owner() {
        use TlsPeer::{Origin, Proxy};
        use straumr_tls::tls::ProtocolFault;
        for (cause, refused) in [
            (TlsError::Certificate(Reason::Expired.into()), true),
            (TlsError::AlertReceived(Alert::UnknownCa), false),
            (
                TlsError::VerifierUnavailable(VerifierUnavailable::new("no clock")),
                false,
            ),
            (TlsError::Protocol(ProtocolFault::NoKeyExchange), false),
        ] {
            for (peer, kind) in [
                (Origin, [ErrorKind::OriginTls, ErrorKind::OriginCertificate]),
                (Proxy, [ErrorKind::ProxyTls, ErrorKind::ProxyCertificate]),
            ] {
                let source = io::Error::new(io::ErrorKind::InvalidData, cause.clone());
                let error = Error::from_tls(peer, source);
                assert_eq!(error.kind(), kind[usize::from(refused)]);
                assert_eq!(error.tls(), Some((peer, &cause)));
                assert!(error.source().unwrap().is::<io::Error>());
            }
        }
        let script = Error::from_tls(
            TlsPeer::PacServer,
            io::Error::other(TlsError::Protocol(ProtocolFault::NoKeyExchange)),
        );
        assert_eq!(script.kind(), ErrorKind::Proxy);
        // The connection under it, and what TLS under the TLS said.
        let error = Error::from_tls(Origin, io::Error::from(io::ErrorKind::BrokenPipe));
        assert_eq!((error.kind(), error.tls()), (ErrorKind::OriginTls, None));
    }

    #[test]
    fn an_answer_that_is_cut_off_is_that_over_any_stream() {
        let cut = || io::Error::new(io::ErrorKind::UnexpectedEof, TlsError::Truncated);
        let mac = || io::Error::new(io::ErrorKind::InvalidData, TlsError::BadRecordMac);
        let origin = Some(TlsPeer::Origin);
        for (peer, reading, error, kind, recorded) in [
            (origin, true, cut(), ErrorKind::Truncated, true),
            (None, true, cut(), ErrorKind::Truncated, false),
            // Reported by a proxy's TLS to that of the origin.
            (
                origin,
                true,
                io::ErrorKind::UnexpectedEof.into(),
                ErrorKind::Truncated,
                false,
            ),
            (origin, false, cut(), ErrorKind::OriginTls, true),
            (origin, true, mac(), ErrorKind::OriginTls, true),
            (
                Some(TlsPeer::Proxy),
                false,
                mac(),
                ErrorKind::ProxyTls,
                true,
            ),
            (None, true, mac(), ErrorKind::Transport, false),
        ] {
            let error = Error::broken(peer, reading, error);
            assert_eq!(error.kind(), kind);
            assert_eq!(error.tls().map(|(peer, _)| peer), peer.filter(|_| recorded));
        }
    }

    /// The reader can be the response of another request.
    #[test]
    fn the_reader_of_a_body_says_nothing_about_this_connection() {
        let other = Error::from_tls(
            TlsPeer::Origin,
            io::Error::new(io::ErrorKind::InvalidData, TlsError::BadRecordMac),
        );
        let error = Error::request_body(other.into());
        assert_eq!((error.kind(), error.tls()), (ErrorKind::RequestBody, None));
        let source = error.source().unwrap().downcast_ref::<io::Error>().unwrap();
        assert!(source.get_ref().unwrap().is::<Error>());
        let short = crate::BodyMismatch::Short;
        let ours = io::Error::other(crate::body::Missed(short));
        let error = Error::request_body(ours);
        assert!(error.source().unwrap().is::<crate::BodyMismatch>());
        // One that a reader took from elsewhere says nothing of this length.
        let error = Error::request_body(io::Error::other(short));
        assert!(error.source().unwrap().is::<io::Error>());
    }

    /// What the total timeout replaces stays in sight, unless it was the same end.
    #[test]
    fn the_total_timeout_keeps_what_it_replaces() {
        let refused = || DialError::Unreachable(io::ErrorKind::ConnectionRefused.into());
        let total = Error::from_dial(ConnectStage::Dial, refused()).behind_total(Deadline::NEVER);
        assert_eq!(total.kind(), ErrorKind::TotalTimeout);
        assert_eq!(total.connect_stage(), Some(ConnectStage::Dial));
        let cause = total.source().unwrap().downcast_ref::<Error>().unwrap();
        assert_eq!(cause.kind(), ErrorKind::Connect);

        let certificate = io::Error::other(TlsError::Certificate(Reason::Expired.into()));
        let total = Error::from_tls(TlsPeer::Origin, certificate).behind_total(Deadline::NEVER);
        assert_eq!(total.tls().unwrap().0, TlsPeer::Origin);

        let timeout = || {
            let slow = io::Error::from(io::ErrorKind::TimedOut);
            Error::with_source(ErrorKind::ConnectTimeout, slow).at_stage(ConnectStage::Tls)
        };
        let start = std::time::Instant::now();
        let [end, earlier] =
            [2, 1].map(|s| Deadline::at(start + std::time::Duration::from_secs(s)));
        // Whether others are told, and whether it was the same end.
        for (error, shared, same) in [
            (timeout().of_deadline(end), false, true),
            // A connector gave another one a part of the time.
            (timeout().of_deadline(earlier), false, false),
            (timeout().of_own_limit(), true, false),
            (timeout(), false, false),
        ] {
            assert_eq!(error.is_shared(), shared);
            let total = error.behind_total(end);
            assert_eq!(total.kind(), ErrorKind::TotalTimeout);
            assert_eq!(total.connect_stage(), Some(ConnectStage::Tls));
            assert_eq!(total.source().unwrap().is::<io::Error>(), same);
            assert!(!total.is_shared());
            // That of another request, which a connector made.
            let outer = total.behind_total(end);
            assert!(outer.source().unwrap().is::<Error>());
        }
    }

    /// Also of what the total timeout replaced and of the attempts before.
    #[test]
    fn an_error_can_do_without_its_origin() {
        let origin = Arc::new(url::Url::parse("https://o.invalid/").unwrap().origin());
        let of = |error: Error, lost: &[Error]| {
            let (stream, evidence) = crate::session::Progress::evidence(None, &[]);
            error.of(&origin, stream, evidence, lost)
        };
        let lost = of(Error::new(ErrorKind::Truncated), &[]);
        let inner = of(
            Error::from_tls(TlsPeer::Origin, io::Error::other(TlsError::BadRecordMac)),
            &[],
        );
        let whole = of(
            inner.behind_total(Deadline::NEVER),
            std::slice::from_ref(&lost),
        );
        let known = |error: &Error| {
            let inner = error.source().unwrap().downcast_ref::<Error>().unwrap();
            assert_eq!(inner.kind(), ErrorKind::OriginTls);
            assert!(inner.source().unwrap().is::<io::Error>());
            [error, inner, &error.lost_attempts()[0]].map(|error| error.origin().is_some())
        };
        assert_eq!(known(&whole), [true; 3]);
        let bare = whole.clone().without_origin();
        assert_eq!(known(&bare), [false; 3]);
        // A copy that somebody else has keeps its own.
        assert_eq!(known(&whole), [true; 3]);
        assert_eq!(bare.kind(), ErrorKind::TotalTimeout);
        assert_eq!(bare.tls(), whole.tls());
        assert_eq!(bare.dispatch(), whole.dispatch());
    }

    #[test]
    fn a_dial_is_named_by_whose_failure_it_was() {
        let io = || io::Error::from(io::ErrorKind::ConnectionRefused);
        let socket = ErrorKind::Local(LocalKind::Socket);
        for (error, kind, reader) in [
            (
                DialError::Local(io()),
                socket,
                io::ErrorKind::ConnectionRefused,
            ),
            (
                DialError::NoRoute(io()),
                ErrorKind::Connect,
                io::ErrorKind::ConnectionRefused,
            ),
            (
                DialError::Silent(io::ErrorKind::TimedOut.into()),
                ErrorKind::Connect,
                io::ErrorKind::ConnectionAborted,
            ),
            (
                DialError::Expired,
                ErrorKind::ConnectTimeout,
                io::ErrorKind::ConnectionAborted,
            ),
        ] {
            let error = Error::from_dial(ConnectStage::Dial, error);
            assert_eq!(error.kind(), kind);
            assert_eq!(error.connect_stage(), Some(ConnectStage::Dial));
            assert!(error.source().unwrap().is::<DialError>());
            assert!(error.to_string().ends_with(", connecting"), "{error}");
            assert_eq!(io::Error::from(error).kind(), reader);
        }
    }

    /// Whoever attached it finds it in `source()`.
    #[test]
    fn foreign_text_is_in_no_debug_and_no_display() {
        const MARKER: &str = "hunter2";
        let foreign = || io::Error::other(MARKER);
        let nested = |error| Error::with_source(ErrorKind::Transport, error);
        for error in [
            nested(foreign()),
            Error::from_tls(TlsPeer::Origin, foreign()),
            Error::with_source(ErrorKind::Proxy, io::Error::other(nested(foreign()))),
            Error::cut_short(Some(&nested(foreign()))),
            Error::request_body(foreign()),
        ] {
            let shown = format!("{error:?} {error:#?} {error}");
            assert!(!shown.contains(MARKER), "{shown}");
        }
        #[derive(Debug)]
        struct Named;
        impl fmt::Display for Named {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(MARKER)
            }
        }
        impl StdError for Named {}
        let hidden = Error::with_source(ErrorKind::Proxy, Named);
        assert!(!format!("{hidden:?}").contains("Named"));
        let vouched = Error::with_plain_source(ErrorKind::Proxy, Named);
        assert!(format!("{vouched:?}").contains("Named"));
        assert!(!vouched.to_string().contains(MARKER));
    }

    /// A reader of `std` goes on after each of the three.
    #[test]
    fn no_failure_tells_a_reader_to_go_on() {
        for (kind, below, expected) in [
            (
                ErrorKind::IdleTimeout,
                None,
                io::ErrorKind::ConnectionAborted,
            ),
            (ErrorKind::Truncated, None, io::ErrorKind::UnexpectedEof),
            (ErrorKind::Decode, None, io::ErrorKind::InvalidData),
            (
                ErrorKind::Transport,
                Some(io::ErrorKind::Interrupted),
                io::ErrorKind::ConnectionAborted,
            ),
            (
                ErrorKind::Transport,
                Some(io::ErrorKind::TimedOut),
                io::ErrorKind::ConnectionAborted,
            ),
            (
                ErrorKind::Transport,
                Some(io::ErrorKind::ConnectionReset),
                io::ErrorKind::ConnectionReset,
            ),
        ] {
            let error = match below {
                Some(below) => Error::with_source(kind, io::Error::from(below)),
                None => Error::new(kind),
            };
            let error = error.into_read();
            assert_eq!(error.kind(), expected);
            assert_eq!(Error::from(error).kind(), kind);
        }
    }
}
