//! Whose failure it was. Every operation that can fail says so itself, and the
//! answer travels beside the error to whoever reports it: neither the kind of
//! an error nor what is behind it tells the client's connection from a database
//! of the application's.
use crate::{FinalStatus, PeerError};
use std::{error::Error, fmt, io, sync::Arc};
use straumr_base::{Known, Shown};
pub use straumr_diagnostics::ServerPhase as Phase;
#[cfg(feature = "web")]
use straumr_http_core::h2::conn::{ConnError, Rejection, ResetCause};
use straumr_time::lasting;

/// Why a request body could not be had. It is the direct payload of every
/// [`io::Error`] that reading a `web::Body` gives, see [`of`](Self::of), and a body
/// that has failed fails the same way again.
///
/// As a reply it gives its [`status`](Self::status). [`NoThread`](Self::NoThread) is no failure of
/// the request there but a `web::Refusal`.
#[derive(Clone)]
#[non_exhaustive]
pub enum BodyError {
    /// The client was too slow.
    Timeout(UploadLimit),
    /// More than the application takes: the route's limit, that of
    /// `web::Body::collect` or
    /// [`Config::collection_limit`](crate::blocking::Config::collection_limit),
    /// or a cap passed to an individual reader.
    TooLarge,
    /// The one-based part being read, or zero before the first delimiter.
    MultipartLimit { part: usize, limit: MultipartLimit },
    /// A wire limit, a violation of HTTP, or a premature end of input.
    Peer(PeerError),
    /// The `content-type` of the request is missing, malformed, no UTF-8, there twice, or
    /// that of something else than the handler asked for. Nothing was read for that, so the
    /// handler can still ask for another format.
    UnsupportedType(DeclarationError),
    /// The `content-encoding` of the request names a coding, such as gzip. This server decodes
    /// none, so whoever took the bytes for the content would get it wrong. Nothing was read for
    /// that. See `web::Route::any_content_coding`.
    UnsupportedCoding,
    /// It is not what the handler asked for. JSON and forms are judged once
    /// all of it is there, and a multipart form as it comes. The error says whether it was
    /// [malformed](ContentError::is_malformed). A query or a path that is not what the
    /// handler asked for turns into this as well, on its way to a reply.
    Content(ContentError),
    /// The connection failed, or on HTTP/2 the stream of this request did, while
    /// the connection can go on. The source says which.
    Io(Arc<io::Error>),
    /// This server does not hand it out: the request was refused at its head,
    /// or its reply is over since, sent or broken off. Or the application has
    /// taken it already, as `web::Request::json` does. The client is not at fault.
    Unavailable,
    /// The system gave this server no thread to wait for the client on.
    NoThread(Arc<io::Error>),
    /// This server lost track of the upload, through a panic in a read for one.
    Invariant,
}

/// The budget that ended an upload. A wait names the one that bounded it, the
/// total if both did, and whatever finds the total over without having waited
/// names that. The first to be noticed counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UploadLimit {
    /// The time for all of it.
    Total,
    /// The time for the next piece.
    Progress,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FieldError {
    Missing,
    Duplicate,
    NonText,
    Malformed,
    Unsupported,
}
impl std::fmt::Display for FieldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Missing => "missing HTTP field",
            Self::Duplicate => "repeated HTTP field or parameter",
            Self::NonText => "HTTP field is not UTF-8",
            Self::Malformed => "malformed HTTP field",
            Self::Unsupported => "unsupported HTTP field value",
        })
    }
}
impl std::error::Error for FieldError where Self: Send + Sync + 'static {}

/// Formats that can be declared by a body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFormat {
    Json,
    Form,
    Multipart,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclarationError {
    pub requested: BodyFormat,
    pub reason: FieldError,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JsonPosition {
    pub line: usize,
    pub column: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MultipartLimit {
    Parts,
    Header,
    Part,
    Total,
    Collection,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MultipartProblem {
    Boundary,
    Disposition,
    Headers,
    Delimiter,
    Tail,
    Incomplete,
    Text,
}

/// Content, or the query of a request, that is not what it should be. It never
/// holds any of it, and neither does it say what a parser said, which may quote
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContentError {
    Json {
        malformed: bool,
        position: JsonPosition,
    },
    Form,
    Query,
    Path {
        malformed: bool,
    },
    Multipart {
        part: usize,
        problem: MultipartProblem,
    },
}

/// What a body was read as, or which other part of the request it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Format {
    Json,
    /// `application/x-www-form-urlencoded`.
    Form,
    /// `multipart/form-data`, the boundary in its `content-type` included.
    Multipart,
    /// The query of the request's target, which is written as a form is.
    Query,
    /// What the captures of the route have taken from the path.
    Path,
}

impl ContentError {
    pub fn format(&self) -> Format {
        match self {
            Self::Json { .. } => Format::Json,
            Self::Form => Format::Form,
            Self::Query => Format::Query,
            Self::Path { .. } => Format::Path,
            Self::Multipart { .. } => Format::Multipart,
        }
    }
    pub fn position(&self) -> Option<JsonPosition> {
        if let Self::Json { position, .. } = self {
            Some(*position)
        } else {
            None
        }
    }
    /// Whether it does not even follow the rules of its format. Otherwise it does, and is not
    /// what the application asked for: a field is missing or has another type, a number is
    /// out of range, or a check of the application's own type has refused it.
    ///
    /// JSON goes by the grammar of RFC 8259 for the whole text, in UTF-8, wherever in it the
    /// first mistake was. A form or a query that anything can be read from is never malformed,
    /// and a multipart form is only refused for that. A path is if a capture
    /// is no UTF-8 behind its percent-encoding.
    pub fn is_malformed(&self) -> bool {
        matches!(
            self,
            Self::Json {
                malformed: true,
                ..
            } | Self::Path { malformed: true }
                | Self::Multipart { .. }
        )
    }
    /// Where the JSON is [malformed](Self::is_malformed), or else where it was refused,
    /// counted from one.
    pub fn line(&self) -> Option<usize> {
        self.position().map(|p| p.line)
    }
    /// The byte in that line, counted from one, or zero ahead of the first.
    pub fn column(&self) -> Option<usize> {
        self.position().map(|p| p.column)
    }
}
impl fmt::Display for ContentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.format() {
            Format::Json if self.is_malformed() => "the content is not valid JSON",
            Format::Json => "the content is not the expected JSON",
            Format::Form => "the content is not the expected form",
            Format::Multipart => "the content is not a valid multipart form",
            Format::Query => "the query is not the expected one",
            Format::Path => "the path is not the expected one",
        })?;
        match self.position() {
            Some(JsonPosition { line, column }) => write!(f, ", at line {line}, column {column}"),
            None => Ok(()),
        }
    }
}
impl Error for ContentError where Self: Send + Sync + 'static {}
impl From<ContentError> for BodyError {
    fn from(error: ContentError) -> Self {
        Self::Content(error)
    }
}

impl From<PeerError> for BodyError {
    fn from(error: PeerError) -> Self {
        Self::Peer(error)
    }
}

/// What a client is told if this server is out of threads, workers or places. It may try
/// again. The web layer makes this answer from a `web::Refusal` alone, which keeps the reason,
/// also for a [`BodyError::NoThread`].
pub(crate) const NO_CAPACITY: FinalStatus = FinalStatus::SERVICE_UNAVAILABLE;

impl BodyError {
    /// The failure of a body, if that is what `error` says itself. What only
    /// has one among its causes may have failed on something else, and what an
    /// adapter makes up, as `read_exact` does behind a good end, has none.
    pub fn of(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }

    /// The status that says whose fault it was: 400, 408, 413, 415 or what the
    /// [`PeerError`] has for the client, 503 if there was no thread, and 500
    /// for the rest.
    pub fn status(&self) -> FinalStatus {
        match self {
            Self::Timeout(_) => FinalStatus::REQUEST_TIMEOUT,
            Self::TooLarge | Self::MultipartLimit { .. } => FinalStatus::CONTENT_TOO_LARGE,
            Self::Peer(error) => error.status().into(),
            Self::UnsupportedType(_) | Self::UnsupportedCoding => {
                FinalStatus::UNSUPPORTED_MEDIA_TYPE
            }
            Self::Content(_) | Self::Io(_) => FinalStatus::BAD_REQUEST,
            Self::NoThread(_) => NO_CAPACITY,
            Self::Unavailable | Self::Invariant => FinalStatus::INTERNAL_SERVER_ERROR,
        }
    }

    /// The kind of the [`io::Error`] this turns into. None of them means that
    /// the read can be tried again.
    pub fn io_kind(&self) -> io::ErrorKind {
        match self {
            Self::Timeout(_) => io::ErrorKind::TimedOut,
            Self::TooLarge
            | Self::MultipartLimit { .. }
            | Self::Peer(_)
            | Self::UnsupportedType(_)
            | Self::UnsupportedCoding
            | Self::Content(_) => io::ErrorKind::InvalidData,
            Self::Io(error) => lasting(error.kind()),
            Self::Unavailable => io::ErrorKind::UnexpectedEof,
            Self::NoThread(_) | Self::Invariant => io::ErrorKind::Other,
        }
    }

    pub(crate) fn cause(&self) -> FailureCause {
        match self {
            Self::Timeout(_) => FailureCause::Timeout,
            Self::TooLarge | Self::MultipartLimit { .. } => FailureCause::Limit,
            Self::Peer(error) => FailureCause::Peer(*error),
            Self::UnsupportedType(_) | Self::UnsupportedCoding | Self::Content(_) => {
                FailureCause::Content
            }
            Self::Io(error) => FailureCause::wire(error),
            Self::Unavailable => FailureCause::Application,
            Self::NoThread(_) => FailureCause::Internal,
            Self::Invariant => FailureCause::Invariant,
        }
    }

    /// What a read of the client says that had until `limit`.
    pub(crate) fn read(error: io::Error, limit: UploadLimit) -> Self {
        if crate::exchange::phase_timeout(&error) {
            Self::Timeout(limit)
        } else {
            Self::Io(Arc::new(error))
        }
    }
}
impl fmt::Debug for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout(limit) => f.debug_tuple("Timeout").field(limit).finish(),
            Self::MultipartLimit { part, limit } => f
                .debug_struct("MultipartLimit")
                .field("part", part)
                .field("limit", limit)
                .finish(),
            Self::TooLarge => f.write_str("TooLarge"),
            Self::Peer(error) => f.debug_tuple("Peer").field(error).finish(),
            Self::UnsupportedType(format) => {
                f.debug_tuple("UnsupportedType").field(format).finish()
            }
            Self::UnsupportedCoding => f.write_str("UnsupportedCoding"),
            Self::Content(error) => f.debug_tuple("Content").field(error).finish(),
            Self::Io(error) => f.debug_tuple("Io").field(&shown(error)).finish(),
            Self::Unavailable => f.write_str("Unavailable"),
            Self::NoThread(error) => f.debug_tuple("NoThread").field(&shown(error)).finish(),
            Self::Invariant => f.write_str("Invariant"),
        }
    }
}
impl fmt::Display for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Timeout(UploadLimit::Total) => "the request body took too long",
            Self::Timeout(UploadLimit::Progress) => "the request body stalled",
            Self::MultipartLimit { part, limit } => {
                return write!(f, "multipart limit {limit:?} exceeded at part {part}");
            }
            Self::TooLarge => "the request body is larger than the application takes",
            Self::Peer(PeerError::OverLimit(_)) => {
                "the request body is over a limit of this server"
            }
            Self::Peer(_) => "the request body breaks HTTP",

            Self::UnsupportedType(_) => {
                "the request does not declare its body as the type that the application takes"
            }
            Self::UnsupportedCoding => {
                "the request body is in a content coding, which the application does not take"
            }
            Self::Content(_) => "the request does not have the content that the application takes",
            Self::Io(_) => "the request body was cut off before its end",
            Self::Unavailable => "the request body is not available any more",
            Self::NoThread(_) => "there is no thread to wait for the request body",
            Self::Invariant => "the server lost track of the request body",
        })
    }
}
impl Error for BodyError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Peer(error) => Some(error),
            Self::Content(error) => Some(error),
            Self::Io(error) | Self::NoThread(error) => Some(&**error),
            Self::Timeout(_)
            | Self::TooLarge
            | Self::MultipartLimit { .. }
            | Self::UnsupportedType(_)
            | Self::UnsupportedCoding
            | Self::Unavailable
            | Self::Invariant => None,
        }
    }
}
impl From<BodyError> for io::Error {
    fn from(error: BodyError) -> Self {
        Self::new(error.io_kind(), error)
    }
}

/// The exchange was cancelled, including when a disconnect check failed. Returning this
/// abandons the exchange without claiming to have answered the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cancelled {
    /// The server has stopped, and the drain time ended before the work did.
    DrainExpired,
    /// The server was aborted, or its listener was dropped or panicked.
    Forced,
    ConnectionDeadline,
    /// The callback deliberately abandoned the exchange.
    Abandoned,
    /// The input ended while monitoring the client.
    InputEnded,
    /// A transport operation reported a departure.
    PeerDisconnected(io::ErrorKind),
    /// The callback's disconnect check failed without establishing departure.
    /// The listener gets the underlying failure.
    ProbeFailed(io::ErrorKind),
    #[cfg(feature = "web")]
    PeerReset(straumr_http_core::h2::ErrorCode),
    #[cfg(feature = "web")]
    MailboxClosed,
}
impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DrainExpired => "the server has stopped and waits no longer",
            Self::Forced => "the server was aborted",
            Self::Abandoned => "the application abandoned the exchange",
            Self::ConnectionDeadline => "the time of the connection is up",
            #[cfg(feature = "web")]
            Self::MailboxClosed => "the stream mailbox closed",
            #[cfg(feature = "web")]
            Self::PeerReset(_) => "the client reset the stream",
            Self::ProbeFailed(_) => "the disconnect check failed",
            Self::InputEnded | Self::PeerDisconnected(_) => "the client has left",
        })
    }
}
impl Error for Cancelled where Self: Send + Sync + 'static {}
impl From<Cancelled> for io::Error {
    fn from(reason: Cancelled) -> Self {
        let kind = match reason {
            Cancelled::ConnectionDeadline => io::ErrorKind::TimedOut,
            Cancelled::PeerDisconnected(kind) | Cancelled::ProbeFailed(kind) => kind,
            #[cfg(feature = "web")]
            Cancelled::PeerReset(_) => io::ErrorKind::ConnectionReset,
            #[cfg(feature = "web")]
            Cancelled::MailboxClosed => io::ErrorKind::BrokenPipe,
            Cancelled::Abandoned | Cancelled::InputEnded => io::ErrorKind::ConnectionAborted,
            Cancelled::DrainExpired | Cancelled::Forced => io::ErrorKind::ConnectionAborted,
        };
        Self::new(kind, reason)
    }
}

/// What a client did wrong on an HTTP/2 connection, or too often.
#[cfg(feature = "web")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http2Error {
    /// It broke a rule or a budget of the whole connection, which has ended.
    Connection(ConnError),
    /// A request was turned down before the application saw it. The connection
    /// goes on.
    Request(Rejection),
    /// A request that the application has was reset for the client's fault. The
    /// connection goes on.
    Stream(ResetCause),
    /// It has cancelled so many requests, or had so many turned down, for those
    /// that were answered, that the connection takes no more of them
    /// ([`reset_budget`](crate::h2::conn::Config::reset_budget)). Those that are open
    /// go on, and the client can send the others on a new connection. That is a
    /// limit of this server and no rule of HTTP/2: a client that does nothing wrong
    /// can get there.
    ResetsSpent,
}
#[cfg(feature = "web")]
impl fmt::Display for Http2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Connection(_) => "the client broke HTTP/2",
            Self::Request(_) => "a request was refused",
            Self::Stream(_) => "a request was reset",
            Self::ResetsSpent => {
                "too many requests were cancelled or refused, and the connection takes no more"
            }
        })
    }
}
#[cfg(feature = "web")]
impl Error for Http2Error
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(match self {
            Self::Connection(error) => error,
            Self::Request(error) => error,
            Self::Stream(error) => error,
            Self::ResetsSpent => return None,
        })
    }
}
#[cfg(feature = "web")]
impl From<Http2Error> for io::Error {
    fn from(error: Http2Error) -> Self {
        Self::new(io::ErrorKind::InvalidData, error)
    }
}
#[cfg(feature = "web")]
impl From<Http2Error> for Failed {
    fn from(error: Http2Error) -> Self {
        Self::new(FailureCause::Http2(error), error.into())
    }
}

/// Whose failure it was, decided where it happened and not from the error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum FailureCause {
    /// The client took longer than a budget of the server or of the system
    /// allows.
    Timeout,
    /// A wire limit, a violation of HTTP, or a premature end of input.
    Peer(PeerError),
    /// The client broke HTTP/2, or a limit of it.
    #[cfg(feature = "web")]
    Http2(Http2Error),
    /// The client sent content that the handler cannot use, or declared it as such.
    Content,
    /// The client sent more than a limit of the application allows.
    Limit,
    /// The connection was ended, by this server or because the client left.
    Cancelled(Cancelled),
    /// The connection broke.
    Transport,
    /// TLS with the client failed, and how. The error beside it says it in full. A
    /// transport that was cut off is [`Transport`](Self::Transport).
    Tls(straumr_diagnostics::TlsFailure),
    /// The application's own: the error of a handler, a reply that cannot be
    /// sent, or a reply's body whose source failed, had another length or was
    /// silent for too long. Whatever code that has taken the connection over
    /// returns is here too, and may only pass on what its connection said.
    Application,
    /// This server or its host, such as a thread that could not be started.
    Internal,
    /// A broken invariant in the server.
    Invariant,
}
impl From<PeerError> for FailureCause {
    fn from(error: PeerError) -> Self {
        Self::Peer(error)
    }
}
impl FailureCause {
    pub(crate) fn diagnostic(&self) -> straumr_diagnostics::ServerCause {
        use straumr_diagnostics::ServerCause;
        match self {
            Self::Timeout => ServerCause::Timeout,
            Self::Peer(PeerError::OverLimit(_)) | Self::Limit => ServerCause::Limit,
            Self::Peer(_) => ServerCause::Malformed,
            #[cfg(feature = "web")]
            Self::Http2(_) => ServerCause::Http2,
            Self::Content => ServerCause::Content,
            Self::Cancelled(_) => ServerCause::Cancelled,
            Self::Transport => ServerCause::Transport,
            Self::Tls(failure) => ServerCause::Tls(*failure),
            Self::Application => ServerCause::Application,
            Self::Internal => ServerCause::Internal,
            Self::Invariant => ServerCause::Invariant,
        }
    }

    /// What an operation on the client's connection said.
    pub(crate) fn wire(error: &io::Error) -> Self {
        if let Some(reason) = crate::time::cancelled(error) {
            return Self::Cancelled(reason);
        }
        // The client may cancel a request, with whatever code.
        #[cfg(feature = "web")]
        if let Some(ResetCause::Peer(code)) = error.get_ref().and_then(|e| e.downcast_ref()) {
            return Self::Cancelled(Cancelled::PeerReset(*code));
        }
        #[cfg(feature = "web")]
        if let Some(broken) = error.get_ref().and_then(|e| e.downcast_ref::<Http2Error>()) {
            return Self::Http2(*broken);
        }
        #[cfg(feature = "tls")]
        {
            use straumr_tls::tls;
            match tls::Error::of(error) {
                Some(tls::Error::Truncated) | None => {}
                Some(error) => return Self::Tls(error.diagnostic()),
            }
        }
        // The system's own timeouts as well, and those that have ended a stream,
        // which go by another kind. Whether a read permits a 408 is
        // for exchange::phase_timeout to say, since the socket may be dead.
        let said = crate::time::said(error);
        if said.kind() == io::ErrorKind::TimedOut || straumr_time::ended_by(said).is_some() {
            Self::Timeout
        } else {
            Self::Transport
        }
    }
}

/// Why a connection ended, from a driver that was given just that one. It
/// turns into its [`io::Error`].
#[non_exhaustive]
pub struct ConnectionError {
    /// What the connection was doing.
    pub phase: Phase,
    pub cause: FailureCause,
    pub error: io::Error,
}
impl fmt::Debug for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionError")
            .field("phase", &self.phase)
            .field("cause", &self.cause)
            .field("error", &shown(&self.error))
            .finish()
    }
}
impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.phase {
            Phase::Setup | Phase::Spawn => "the connection could not be set up",
            Phase::Handshake => "the handshake failed",
            Phase::Head => "the connection ended before the next request was there",
            Phase::Handler => "the connection ended while its request was handled",
            Phase::Continue => "the client could not be told to send the request body",
            Phase::Body => "the connection ended during a request body",
            Phase::Completion => "the connection ended before its request was answered",
            Phase::Response => "a response was not sent in full",
            Phase::Linger => "the connection was not closed properly",
            Phase::Connection => "the time of the connection was up",
            Phase::Upgrade => "the upgraded connection failed",
            // `Phase` belongs to straumr-diagnostics and can grow there.
            _ => "the connection failed",
        })
    }
}
impl Error for ConnectionError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.error)
    }
}
impl From<ConnectionError> for io::Error {
    fn from(ended: ConnectionError) -> Self {
        io::Error::new(ended.error.kind(), ended)
    }
}
impl ConnectionError {
    /// Discard the connection phase and classification explicitly.
    pub fn into_inner(self) -> io::Error {
        self.error
    }
}

/// A listener could not be made ready, or the last of them cannot go on, which ended
/// the server. One that fails while others go on is only told of, in
/// [`ListenerEvent::AcceptFailed`](crate::ListenerEvent::AcceptFailed). If a listener could not
/// be made ready, this is the direct payload of the [`io::Error`] that serving returns. Once the
/// server has run, it is that of [`ServeFailure::error`](crate::blocking::ServeFailure::error).
/// The kind is the same in both.
/// The original, with the code of the operating system, is its source.
pub struct ListenerError {
    listener: usize,
    operation: ListenerOperation,
    error: Arc<io::Error>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerOperation {
    Prepare,
    Accept,
}

impl fmt::Display for ListenerOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Prepare => "get ready",
            Self::Accept => "accept",
        })
    }
}

impl ListenerError {
    pub fn operation(&self) -> ListenerOperation {
        self.operation
    }

    /// `operation` completes "could not".
    pub(crate) fn wrap(
        listener: usize,
        operation: ListenerOperation,
        error: Arc<io::Error>,
    ) -> io::Error {
        io::Error::new(
            error.kind(),
            Self {
                listener,
                operation,
                error,
            },
        )
    }
    /// Which listener it was, counted as in the [`ListenerEvent`](crate::ListenerEvent)s.
    pub fn listener(&self) -> usize {
        self.listener
    }
    /// What the listener said, with its `raw_os_error()`.
    pub fn error(&self) -> &io::Error {
        &self.error
    }
}
impl fmt::Debug for ListenerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListenerError")
            .field("listener", &self.listener)
            .field("operation", &self.operation)
            .field("error", &shown(&*self.error))
            .finish()
    }
}
impl fmt::Display for ListenerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "listener {} could not {}", self.listener, self.operation)
    }
}
impl Error for ListenerError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.error)
    }
}

/// An error and whose it was, on the way to whoever reports it. There is no
/// conversion from an [`io::Error`] on purpose: each place that has one says
/// where it comes from.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct Failed(Report);

/// The read-only view of a failure. Only an origin can construct a Failed.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct Report {
    /// If that is not what the connection is doing by the time of the report.
    pub phase: Option<Phase>,
    pub cause: FailureCause,
    pub error: io::Error,
}
impl crate::exchange::HeadFailure {
    pub fn failed(&self) -> Failed {
        match self {
            Self::Parse(e) => Failed::new(
                FailureCause::from(*e),
                io::Error::new(io::ErrorKind::InvalidData, *e),
            ),
            Self::Timeout => Failed::new(FailureCause::Timeout, crate::time::expired()),
        }
    }
}

impl std::ops::Deref for Failed {
    type Target = Report;
    fn deref(&self) -> &Report {
        &self.0
    }
}

#[cfg(feature = "web")]
pub(crate) struct Recorded(Option<Phase>, FailureCause, Kept);
#[cfg(feature = "web")]
impl Recorded {
    pub fn told(&self) -> io::Error {
        self.2.told()
    }
    pub fn restore(self) -> Failed {
        Failed(Report {
            phase: self.0,
            cause: self.1,
            error: self.2.into_error(),
        })
    }
}

impl Failed {
    pub fn into_error(self) -> io::Error {
        self.0.error
    }
    #[cfg(feature = "web")]
    pub fn record(self) -> Recorded {
        Recorded(self.phase, self.cause, Kept::new(self.0.error))
    }
    fn new(cause: FailureCause, error: io::Error) -> Self {
        Self(Report {
            phase: (cause == FailureCause::Cancelled(Cancelled::ConnectionDeadline))
                .then_some(Phase::Connection),
            cause,
            error,
        })
    }
    /// From an operation on the client's connection.
    pub fn wire(error: io::Error) -> Self {
        Self::new(FailureCause::wire(&error), error)
    }
    /// From the application, whatever it says.
    pub fn application(error: io::Error) -> Self {
        Self::new(FailureCause::Application, error)
    }
    /// What a handler returned. A body that it could not read is not its fault.
    /// Later, once there is a reply, no error speaks of that any more.
    #[cfg(feature = "web")]
    pub fn handler(error: io::Error) -> Self {
        let cause = BodyError::of(&error).map_or(FailureCause::Application, BodyError::cause);
        Self::new(cause, error)
    }
    pub fn internal(error: io::Error) -> Self {
        Self::new(FailureCause::Internal, error)
    }
    /// From code that has the connection itself, and may have heard from it
    /// that the server has ended it.
    #[cfg(feature = "web")]
    pub fn callback(error: io::Error) -> Self {
        let reason = error.get_ref().and_then(|e| e.downcast_ref::<Cancelled>());
        match reason.copied() {
            Some(reason) => Self::new(FailureCause::Cancelled(reason), error),
            None => Self::new(FailureCause::Application, error),
        }
    }
    pub fn at(self, phase: Phase) -> Self {
        if self.phase == Some(Phase::Connection) {
            return self;
        }
        Self(Report {
            phase: Some(phase),
            ..self.0
        })
    }
    /// Pin the phase in which this ended the connection. If its time was up,
    /// that is the phase, whatever it was doing.
    pub fn during(self, phase: Phase) -> Self {
        self.at(phase)
    }
    /// Also `tell` whoever still reads a body that this has ended. Both sides
    /// get the same error.
    #[cfg(feature = "web")]
    pub fn shared(self, tell: impl FnOnce(&BodyError)) -> Self {
        self.kept(|kept| tell(&BodyError::Io(kept.share())))
    }
    /// The same for anybody else.
    #[cfg(feature = "web")]
    pub fn kept(self, tell: impl FnOnce(&Kept)) -> Self {
        let record = self.record();
        tell(&record.2);
        record.restore()
    }
    /// Whether this server ended the operation itself, to stop or to give the
    /// place to another peer. What failed before that is no such thing, even
    /// if the connection has to go by the time somebody asks.
    pub fn cut_short(&self) -> bool {
        cut_short(&self.error)
    }
    /// How the client has left, if that is all this says. Neither a time that was up nor
    /// this server's own end of the wait is that, although a stream may say of
    /// both that the connection was aborted.
    pub fn departure(&self) -> Option<io::ErrorKind> {
        match self.cause {
            FailureCause::Cancelled(Cancelled::PeerDisconnected(kind)) => Some(kind),
            FailureCause::Cancelled(Cancelled::InputEnded) => {
                Some(io::ErrorKind::ConnectionAborted)
            }
            #[cfg(feature = "web")]
            FailureCause::Cancelled(Cancelled::PeerReset(_)) => {
                Some(io::ErrorKind::ConnectionReset)
            }
            FailureCause::Transport if !self.cut_short() => {
                match crate::time::said(&self.error).kind() {
                    // TLS without a close_notify. Whoever leaves need not send one.
                    io::ErrorKind::UnexpectedEof => Some(io::ErrorKind::ConnectionAborted),
                    kind => is_gone(kind).then_some(kind),
                }
            }
            _ => None,
        }
    }
    /// Whether a handshake ended with this because the server stops or wants
    /// the place. Of a server that is `stopping` that is also its own end of the
    /// drain or an abort, and a transport that it may have shut.
    pub fn handshake_interrupted(&self, stopping: bool) -> bool {
        let by_stop = match self.cause {
            FailureCause::Cancelled(Cancelled::DrainExpired | Cancelled::Forced) => true,
            FailureCause::Transport => !stands(&self.error),
            _ => false,
        };
        self.cut_short() || (stopping && by_stop)
    }
    pub fn ended(self, current: Phase) -> ConnectionError {
        ConnectionError {
            phase: self.phase.unwrap_or(current),
            cause: self.cause,
            error: self.0.error,
        }
    }
}
impl From<Cancelled> for Failed {
    fn from(reason: Cancelled) -> Self {
        Self::new(FailureCause::Cancelled(reason), reason.into())
    }
}
/// Whoever gave the driver a connection has set it up so.
impl From<crate::InvalidSetting> for Failed {
    fn from(error: crate::InvalidSetting) -> Self {
        Self::application(error.into())
    }
}
impl From<BodyError> for Failed {
    fn from(error: BodyError) -> Self {
        Self::new(error.cause(), error.into())
    }
}

/// Socket errors that preclude a reply. EOF can still leave the write half open.
pub(crate) fn is_gone(kind: io::ErrorKind) -> bool {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, NotConnected};
    matches!(
        kind,
        BrokenPipe | ConnectionAborted | ConnectionReset | NotConnected
    )
}

/// What a look at the peer has found, where its end means that it has left. An
/// error that says anything else keeps its cause.
pub(crate) fn departed(error: io::Error) -> Failed {
    let failed = Failed::wire(error);
    match failed.departure() {
        Some(kind) if failed.cause == FailureCause::Transport => {
            Cancelled::PeerDisconnected(kind).into()
        }
        _ => failed,
    }
}
/// What has come of closing a connection on which nothing is owed any more. That the
/// client has left by then is no failure: that the system has taken a reply never said that
/// it would arrive, and what the system says of a client that is gone, if anything,
/// depends on who was first by a moment. All there is to go by is the kind of the
/// error, also from a stream of the application's. Other than that a goodbye can fail
/// as anything else can.
pub(crate) fn goodbye(result: io::Result<()>) -> Result<(), Failed> {
    match result.map_err(Failed::wire) {
        Err(failed) if failed.departure().is_some() => Ok(()),
        result => result,
    }
}
/// Whether `error` is something that neither this server nor a clock can have
/// caused by ending the connection: TLS has judged what the peer sent, or the
/// system says something else than that the socket has ended. Once this server
/// has shut a socket, the system can call it reset if the peer goes on sending,
/// and nobody can tell that from a reset by the peer.
pub(crate) fn stands(error: &io::Error) -> bool {
    #[cfg(feature = "tls")]
    if straumr_tls::tls::Error::of(error).is_some() {
        return true;
    }
    let error = crate::time::said(error);
    error.raw_os_error().is_some() && !is_gone(error.kind())
}
/// What a read of a head comes to on a socket that this server may have shut.
/// Ask last, after every look at a clock: if the server has called the
/// connection back by then, that is what ended the read, whatever it says, be
/// it that a time is up. Only an error that [`stands`] is told all the same.
pub(crate) fn settle<T>(read: io::Result<T>, called_back: impl FnOnce() -> bool) -> io::Result<T> {
    if read.as_ref().is_err_and(stands) || !called_back() {
        return read;
    }
    Err(CutShort.into())
}
/// See [`Failed::cut_short`].
pub(crate) fn cut_short(error: &io::Error) -> bool {
    matches!(crate::time::said(error).get_ref(), Some(payload) if payload.is::<CutShort>())
}
/// This server gave up waiting for the peer, see [`Failed::cut_short`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct CutShort;
impl fmt::Display for CutShort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the server ended the connection")
    }
}
impl Error for CutShort where Self: Send + Sync + 'static {}
impl From<CutShort> for io::Error {
    fn from(cut: CutShort) -> Self {
        Self::new(io::ErrorKind::ConnectionAborted, cut)
    }
}

/// A driver invariant failed before the next operation could start.
#[cfg(feature = "web")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverFault {
    MissingTrailers,
    MissingSource,
    MissingBody,
    HandoffMismatch,
    RepeatedPreparation,
    ResumedAfterFailure,
    NotPrepared,
    MissingHome,
    LostLease,
    ParserFull,
    HeadFull,
    UploadPanic,
}
#[cfg(feature = "web")]
impl fmt::Display for DriverFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingTrailers => "trailer future ended without a result",
            Self::MissingSource => "a reply declares a body it has not",
            Self::MissingBody => "the engine waits for a body",
            Self::HandoffMismatch => "a handoff that only one side knows of",
            Self::RepeatedPreparation => "a body is furnished once",
            Self::ResumedAfterFailure => "a body goes on after its failure",
            Self::NotPrepared => "a body that nobody has furnished",
            Self::MissingHome => "no app has said where this body runs",
            Self::LostLease => "the connection did not come back from an upload",
            Self::ParserFull => "parser input full",
            Self::HeadFull => "HTTP head buffer is full",
            Self::UploadPanic => "a read of the upload panicked",
        })
    }
}
#[cfg(feature = "web")]
impl Error for DriverFault where Self: Send + Sync + 'static {}

/// A source of a reply's body that let its budget pass.
#[cfg(feature = "web")]
#[derive(Clone, Copy, Debug)]
pub struct Silent;
#[cfg(feature = "web")]
impl fmt::Display for Silent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the source of the response body was silent for too long")
    }
}
#[cfg(feature = "web")]
impl Error for Silent where Self: Send + Sync + 'static {}
#[cfg(feature = "web")]
impl From<Silent> for Failed {
    fn from(_: Silent) -> Self {
        let error = io::Error::new(io::ErrorKind::TimedOut, Silent);
        Failed::application(error)
    }
}

/// An error that one side reports, while the other, which can lose or replace
/// it, has to be told as well.
#[cfg(feature = "web")]
#[derive(Clone)]
pub(crate) struct Kept(Arc<io::Error>);
#[cfg(feature = "web")]
impl Kept {
    pub fn new(error: io::Error) -> Self {
        Self(Arc::new(error))
    }
    pub fn shared(error: Arc<io::Error>) -> Self {
        Self(error)
    }
    /// Whether the end of the client's input was taken for its departure. A reset or
    /// a write that has failed is something else that happened.
    pub fn is_input_end(&self) -> bool {
        let gone = Cancelled::InputEnded;
        crate::time::cancelled(&self.0) == Some(gone)
    }
    pub fn share(&self) -> Arc<io::Error> {
        Arc::clone(&self.0)
    }
    /// For the side that does not report it. An error that [`ours!`] lists as copied has
    /// a copy as its payload here, so everybody finds it where it was. Of any other the
    /// original is the source of this one. Its text is somebody else's code and is not
    /// asked for.
    pub fn told(&self) -> io::Error {
        let error = &*self.0;
        // A writer repeats this failure on every call. Recreating a raw
        // Interrupted would keep write_all retrying forever.
        let kind = lasting(error.kind());
        if kind == error.kind()
            && let Some(code) = error.raw_os_error()
        {
            return io::Error::from_raw_os_error(code);
        }
        if let Some(payload) = error.get_ref().and_then(|payload| copied(payload)) {
            return io::Error::new(kind, payload);
        }
        io::Error::new(kind, self.clone())
    }
    /// The original for the side that does, unless the other has it still.
    /// What the server recognises it by is the same then.
    pub fn into_error(self) -> io::Error {
        Arc::try_unwrap(self.0).unwrap_or_else(|shared| Self(shared).told())
    }
}
#[cfg(feature = "web")]
impl fmt::Debug for Kept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        shown(self).fmt(f)
    }
}
#[cfg(feature = "web")]
impl fmt::Display for Kept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the body has failed")
    }
}
#[cfg(feature = "web")]
impl Error for Kept
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.0)
    }
}

/// `Debug` of an error that may be anybody's.
pub(crate) fn shown<'a>(error: &'a (dyn Error + 'static)) -> Shown<'a> {
    Shown::new(error, known)
}

/// The error that was shared, if this is what one side got of it. Its payload alone does not
/// say that: whoever has the error can put that into another one, which has a kind of its own
/// and is none of ours.
pub(crate) fn unshared(error: &io::Error) -> &io::Error {
    #[cfg(feature = "web")]
    {
        let mut error = error;
        while let Some(Kept(original)) = error.get_ref().and_then(|e| e.downcast_ref())
            && error.kind() == lasting(original.kind())
        {
            error = original;
        }
        error
    }
    #[cfg(not(feature = "web"))]
    error
}

/// The error types of this crate, and what becomes of each if it is shown and if two sides
/// have it. A new one goes into one of the groups:
///
/// - `copied`: its `Debug` quotes nobody, and it can be cloned. Both sides have it as the
///   direct payload of their error.
/// - `whole`: its `Debug` quotes nobody, but it holds what cannot be cloned. If it is shared,
///   one side finds it as the source of a [`Kept`]. So nothing may look for one of these in an
///   error that can have been shared.
/// - `below`: of the crates below, which say themselves how it is shown. It is copied because
///   this server or its applications look for it.
///
/// Wrappers around an I/O error that can be anybody's are in [`known`] and [`copied`]
/// themselves.
///
/// [`RouteError`](crate::router::RouteError) and [`MountError`](crate::router::MountError)
/// describe registration, outside the connection error path. Their formatters
/// omit the text that callers may inspect on the errors themselves.
macro_rules! ours {
    (
        copied: $($(#[$copied_if:meta])* $copied:ty),* ;
        whole: $($(#[$whole_if:meta])* $whole:ty),* ;
        below: $($(#[$below_if:meta])* $below:ty),* ;
    ) => {
        fn plain<'a>(error: &'a (dyn Error + 'static)) -> Option<Known<'a>> {
            straumr_base::plain!(error;
                $($(#[$copied_if])* $copied,)*
                $($(#[$whole_if])* $whole,)*
            )
        }
        #[cfg(feature = "web")]
        fn copied_plain(error: &(dyn Error + 'static)) -> Option<Box<dyn Error + Send + Sync>> {
            $(
                $(#[$copied_if])*
                if let Some(error) = error.downcast_ref::<$copied>() {
                    return Some(Box::new(error.clone()));
                }
            )*
            $(
                $(#[$below_if])*
                if let Some(error) = error.downcast_ref::<$below>() {
                    return Some(Box::new(error.clone()));
                }
            )*
            None
        }
    };
}
ours! {
    copied:
        BodyError,
        ContentError,
        Cancelled,
        CutShort,
        crate::HandoffRefused,
        crate::InvalidSetting,
        crate::blocking::BufferedFinalRequired,
        crate::time::Expired,
        #[cfg(feature = "web")]
        Http2Error,
        #[cfg(feature = "web")]
        Silent,
        #[cfg(feature = "web")]
        DriverFault,
        #[cfg(feature = "web")]
        crate::web::NoPlace,
        #[cfg(feature = "web")]
        crate::web::NoValue,
        #[cfg(feature = "web")]
        crate::web::InvalidReply,
        #[cfg(feature = "web")]
        crate::web::sse::InvalidField,
        #[cfg(feature = "web")]
        FieldError,
        #[cfg(feature = "web")]
        crate::web::headers::CookieError,
        #[cfg(feature = "web")]
        crate::web::RewriteError,
        #[cfg(feature = "compression")]
        crate::web::ZstdStalled,
        #[cfg(feature = "web")]
        crate::web::NoWorker,
        #[cfg(feature = "web")]
        crate::web::Refusal,
        #[cfg(feature = "web")]
        crate::web::forwarded::WalkError,
        #[cfg(feature = "extract")]
        crate::web::extract::PathError,
        #[cfg(feature = "tls")]
        crate::tls::GenerationError;
    whole:
        ConnectionError,
        ListenerError,
        crate::events::ServeFailure,
        #[cfg(feature = "files")]
        crate::web::files::FileError,
        #[cfg(feature = "tls")]
        crate::tls::IdentityError,
        #[cfg(feature = "tls")]
        crate::tls::ReplaceError,
        // Only the handshake and the outbox look for it, before anybody else has the error.
        #[cfg(feature = "tls")]
        crate::tls::stream::WireTimeout;
    below:
        crate::UsageError,
        #[cfg(feature = "web")]
        ResetCause,
        #[cfg(feature = "tls")]
        straumr_tls::tls::Error,
        #[cfg(feature = "tls")]
        straumr_tls::tls::NotSigningKey;
}

/// A copy for whoever shares the error, see [`ours!`]. That of a wrapper holds the same
/// original, so sharing an error again adds nothing to its chain.
#[cfg(feature = "web")]
fn copied(error: &(dyn Error + 'static)) -> Option<Box<dyn Error + Send + Sync>> {
    if let Some(kept) = error.downcast_ref::<Kept>() {
        return Some(Box::new(kept.clone()));
    }
    if let Some(failure) = error.downcast_ref::<crate::web::outbox::Failure>() {
        return Some(Box::new(failure.clone()));
    }
    copied_plain(error)
}

/// The errors of this crate and of those below it, for [`shown`].
fn known<'a>(error: &'a (dyn Error + 'static)) -> Option<Known<'a>> {
    if let Some(wake) = error.downcast_ref::<crate::blocking::WakeError>() {
        return Some(Known::Around(wake.operation(), &wake.error));
    }
    #[cfg(feature = "web")]
    if let Some(Kept(source)) = error.downcast_ref() {
        return Some(Known::Around("Kept", source));
    }
    #[cfg(feature = "web")]
    if let Some(crate::web::outbox::Failure(source)) = error.downcast_ref() {
        return Some(Known::Around("Failure", source));
    }
    let known = plain(error).or_else(|| straumr_http_core::known(error));
    // TLS already visits time.
    #[cfg(feature = "tls")]
    let known = known.or_else(|| straumr_tls::known(error));
    #[cfg(not(feature = "tls"))]
    let known = known.or_else(|| straumr_time::known(error));
    known
}

#[cfg(test)]
mod tests;
