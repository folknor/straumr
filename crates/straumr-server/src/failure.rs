//! Whose failure it was. Every operation that can fail says so itself, and the
//! answer travels beside the error to whoever reports it: neither the kind of
//! an error nor what is behind it tells the client's connection from a database
//! of the application's.
use crate::{FinalStatus, OverLimit, PeerError};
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
/// As a reply it gives its [`status`](Self::status).
#[derive(Clone)]
#[non_exhaustive]
pub enum BodyError {
    /// The client was too slow.
    Timeout(UploadLimit),
    /// More than the application takes: the route's limit, that of
    /// `web::Body::collect` or
    /// [`Config::collection_limit`](crate::blocking::Config::collection_limit),
    /// or one of a multipart reader's.
    TooLarge,
    /// The client broke HTTP, or left before the end.
    Malformed(PeerError),
    /// The client sent more than the [`Limits`](crate::Limits) of the server allow, such as
    /// [`max_body`](crate::Limits::max_body). It broke no rule of HTTP.
    OverLimit(OverLimit),
    /// The `content-type` of the request is missing, malformed, no UTF-8, there twice, or
    /// that of something else than the handler asked for. Nothing was read for that, so the
    /// handler can still ask for another format.
    UnsupportedType(Format),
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

/// Content, or the query of a request, that is not what it should be. It never
/// holds any of it, and neither does it say what a parser said, which may quote
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentError {
    format: Format,
    malformed: bool,
    position: Option<(usize, usize)>,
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
    /// It is well-formed, and not what the application asked for.
    #[cfg(any(feature = "form", feature = "extract"))]
    pub(crate) fn other(format: Format) -> Self {
        Self {
            format,
            malformed: false,
            position: None,
        }
    }
    #[cfg(any(feature = "multipart", feature = "extract"))]
    pub(crate) fn malformed(format: Format) -> Self {
        Self {
            format,
            malformed: true,
            position: None,
        }
    }
    /// Read JSON as a `T`. Bytes that are no UTF-8 are no JSON, also in a part that `T`
    /// has no use for and the parser would pass over.
    #[cfg(feature = "json")]
    pub(crate) fn read_json<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T, Self> {
        let refused = |malformed, line, column| Self {
            format: Format::Json,
            malformed,
            position: Some((line, column)),
        };
        let text = std::str::from_utf8(data).map_err(|error| {
            let before = &data[..error.valid_up_to()];
            let lines = before.split(|&b| b == b'\n');
            let last = lines.clone().next_back().unwrap_or_default();
            refused(true, lines.count(), last.len() + 1)
        })?;
        serde_json::from_str(text).map_err(|error| {
            // The parser stops at the first thing that does not fit, and has seen
            // nothing of the rest by then. Nor does the category of its error tell: it
            // calls a number that is too large a mistake in the syntax.
            match serde_json::from_str::<serde::de::IgnoredAny>(text) {
                Ok(_) => refused(false, error.line(), error.column()),
                Err(error) => refused(true, error.line(), error.column()),
            }
        })
    }
    #[cfg(feature = "form")]
    pub(crate) fn read_form<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T, Self> {
        serde_urlencoded::from_bytes(data).map_err(|_| Self::other(Format::Form))
    }
    pub fn format(&self) -> Format {
        self.format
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
        self.malformed
    }
    /// Where the JSON is [malformed](Self::is_malformed), or else where it was refused,
    /// counted from one.
    pub fn line(&self) -> Option<usize> {
        self.position.map(|(line, _)| line)
    }
    /// The byte in that line, counted from one, or zero ahead of the first.
    pub fn column(&self) -> Option<usize> {
        self.position.map(|(_, column)| column)
    }
}
impl fmt::Display for ContentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.format {
            Format::Json if self.malformed => "the content is not valid JSON",
            Format::Json => "the content is not the expected JSON",
            Format::Form => "the content is not the expected form",
            Format::Multipart => "the content is not a valid multipart form",
            Format::Query => "the query is not the expected one",
            Format::Path => "the path is not the expected one",
        })?;
        match self.position {
            Some((line, column)) => write!(f, ", at line {line}, column {column}"),
            None => Ok(()),
        }
    }
}
impl Error for ContentError {}
impl From<ContentError> for BodyError {
    fn from(error: ContentError) -> Self {
        Self::Content(error)
    }
}

impl From<PeerError> for BodyError {
    fn from(error: PeerError) -> Self {
        match error {
            PeerError::OverLimit(over) => Self::OverLimit(over),
            error => Self::Malformed(error),
        }
    }
}

/// What a client is told if this server is out of threads, workers or places. It may try
/// again. The web layer says so with `web::Reply::refused` alone, which keeps the reason.
pub(crate) const NO_CAPACITY: FinalStatus = FinalStatus::SERVICE_UNAVAILABLE;

impl BodyError {
    /// The failure of a body, if that is what `error` says itself. What only
    /// has one among its causes may have failed on something else, and what an
    /// adapter makes up, as `read_exact` does behind a good end, has none.
    pub fn of(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }

    /// The status that says whose fault it was: 400, 408, 413, 415 or what the
    /// [`PeerError`] or the [`OverLimit`] has for the client, 503 if there was no thread, and 500
    /// for the rest.
    pub fn status(&self) -> FinalStatus {
        match self {
            Self::Timeout(_) => FinalStatus::REQUEST_TIMEOUT,
            Self::TooLarge => FinalStatus::CONTENT_TOO_LARGE,
            Self::Malformed(error) => error.status(),
            Self::OverLimit(over) => over.status(),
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
            | Self::Malformed(_)
            | Self::OverLimit(_)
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
            Self::TooLarge => FailureCause::Limit,
            Self::Malformed(error) => FailureCause::Malformed(*error),
            Self::OverLimit(over) => FailureCause::OverLimit(*over),
            Self::UnsupportedType(_) | Self::UnsupportedCoding | Self::Content(_) => {
                FailureCause::Content
            }
            Self::Io(error) => FailureCause::wire(error),
            Self::Unavailable => FailureCause::Application,
            Self::NoThread(_) | Self::Invariant => FailureCause::Internal,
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
            Self::TooLarge => f.write_str("TooLarge"),
            Self::Malformed(error) => f.debug_tuple("Malformed").field(error).finish(),
            Self::OverLimit(over) => f.debug_tuple("OverLimit").field(over).finish(),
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
            Self::TooLarge => "the request body is larger than the application takes",
            Self::Malformed(_) => "the request body breaks HTTP",
            Self::OverLimit(_) => "the request body is over a limit of this server",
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
impl Error for BodyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Malformed(error) => Some(error),
            Self::OverLimit(over) => Some(over),
            Self::Content(error) => Some(error),
            Self::Io(error) | Self::NoThread(error) => Some(&**error),
            Self::Timeout(_)
            | Self::TooLarge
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

/// The connection expired, was aborted, or lost its peer. Returning this
/// abandons the exchange without claiming to have answered the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cancelled {
    /// The server has stopped, and the drain time ended before the work did.
    DrainExpired,
    /// The server was aborted, or its listener was dropped or panicked.
    Forced,
    ConnectionDeadline,
    PeerDisconnected(io::ErrorKind),
}
impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DrainExpired => "the server has stopped and waits no longer",
            Self::Forced => "the server was aborted",
            Self::ConnectionDeadline => "the time of the connection is up",
            Self::PeerDisconnected(_) => "the client has left",
        })
    }
}
impl Error for Cancelled {}
impl From<Cancelled> for io::Error {
    fn from(reason: Cancelled) -> Self {
        let kind = match reason {
            Cancelled::ConnectionDeadline => io::ErrorKind::TimedOut,
            Cancelled::PeerDisconnected(kind) => kind,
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
impl Error for Http2Error {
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
    /// The client broke HTTP.
    Malformed(PeerError),
    /// The client sent more than the [`Limits`](crate::Limits) of the server allow.
    #[cfg_attr(
        feature = "web",
        doc = "On HTTP/2 that is an [`Http2Error::Request`] or an [`Http2Error::Stream`], except for a body."
    )]
    OverLimit(OverLimit),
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
}
impl From<PeerError> for FailureCause {
    fn from(error: PeerError) -> Self {
        match error {
            PeerError::OverLimit(over) => Self::OverLimit(over),
            error => Self::Malformed(error),
        }
    }
}
impl FailureCause {
    pub(crate) fn diagnostic(&self) -> straumr_diagnostics::ServerCause {
        use straumr_diagnostics::ServerCause;
        match self {
            Self::Timeout => ServerCause::Timeout,
            Self::Malformed(_) => ServerCause::Malformed,
            #[cfg(feature = "web")]
            Self::Http2(_) => ServerCause::Http2,
            Self::Content => ServerCause::Content,
            Self::Limit | Self::OverLimit(_) => ServerCause::Limit,
            Self::Cancelled(_) => ServerCause::Cancelled,
            Self::Transport => ServerCause::Transport,
            Self::Tls(failure) => ServerCause::Tls(*failure),
            Self::Application => ServerCause::Application,
            Self::Internal => ServerCause::Internal,
        }
    }

    /// What an operation on the client's connection said.
    pub(crate) fn wire(error: &io::Error) -> Self {
        if let Some(reason) = crate::time::cancelled(error) {
            return Self::Cancelled(reason);
        }
        // The client may cancel a request, with whatever code.
        #[cfg(feature = "web")]
        if let Some(ResetCause::Peer(_)) = error.get_ref().and_then(|e| e.downcast_ref()) {
            let kind = io::ErrorKind::ConnectionReset;
            return Self::Cancelled(Cancelled::PeerDisconnected(kind));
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
impl Error for ConnectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.error)
    }
}
impl From<ConnectionError> for io::Error {
    fn from(ended: ConnectionError) -> Self {
        ended.error
    }
}

/// A listener could not be made ready, or the last of them cannot go on, which ended
/// the server. One that fails while others go on is only told of, in
/// [`ListenerEvent::AcceptFailed`](crate::ListenerEvent::AcceptFailed). This is the
/// direct payload of the [`io::Error`] that serving returns, and has the same kind.
/// The original, with the code of the operating system, is its source.
pub struct ListenerError {
    listener: usize,
    operation: &'static str,
    error: io::Error,
}
impl ListenerError {
    /// `operation` completes "could not".
    pub(crate) fn wrap(listener: usize, operation: &'static str, error: io::Error) -> io::Error {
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
            .field("error", &shown(&self.error))
            .finish()
    }
}
impl fmt::Display for ListenerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "listener {} could not {}", self.listener, self.operation)
    }
}
impl Error for ListenerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.error)
    }
}

/// An error and whose it was, on the way to whoever reports it. There is no
/// conversion from an [`io::Error`] on purpose: each place that has one says
/// where it comes from.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct Failed {
    /// If that is not what the connection is doing by the time of the report.
    pub phase: Option<Phase>,
    pub cause: FailureCause,
    pub error: io::Error,
}
impl Failed {
    pub fn new(cause: FailureCause, error: io::Error) -> Self {
        Self {
            phase: None,
            cause,
            error,
        }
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
        Self {
            phase: Some(phase),
            ..self
        }
    }
    /// Pin the phase in which this ended the connection. If its time was up,
    /// that is the phase, whatever it was doing.
    pub fn during(self, phase: Phase) -> Self {
        let over = self.cause == FailureCause::Cancelled(Cancelled::ConnectionDeadline);
        self.at(if over { Phase::Connection } else { phase })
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
        let kept = Kept::new(self.error);
        tell(&kept);
        Self {
            error: kept.into_error(),
            ..self
        }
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
            error: self.error,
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
#[cfg(feature = "web")]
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
impl Error for CutShort {}
impl From<CutShort> for io::Error {
    fn from(cut: CutShort) -> Self {
        Self::new(io::ErrorKind::ConnectionAborted, cut)
    }
}

/// A source of a reply's body that let its budget pass.
#[cfg(feature = "web")]
#[derive(Clone, Copy, Debug)]
struct Silent;
#[cfg(feature = "web")]
impl fmt::Display for Silent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the source of the response body was silent for too long")
    }
}
#[cfg(feature = "web")]
impl Error for Silent {}
#[cfg(feature = "web")]
pub(crate) fn silent() -> Failed {
    let error = io::Error::new(io::ErrorKind::TimedOut, Silent);
    Failed::new(FailureCause::Application, error)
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
    pub fn is_departure(&self) -> bool {
        let gone = Cancelled::PeerDisconnected(io::ErrorKind::ConnectionAborted);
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
        if let Some(code) = error.raw_os_error() {
            return io::Error::from_raw_os_error(code);
        }
        let kind = lasting(error.kind());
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
impl Error for Kept {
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
/// identify a failed registration by printing the application's pattern or prefix.
/// Keep both out of here since even an invalid input is printed in full.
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
        crate::web::NoPlace,
        #[cfg(feature = "web")]
        crate::web::NoValue,
        #[cfg(feature = "web")]
        crate::web::NoWorker,
        #[cfg(feature = "web")]
        crate::web::Refusal,
        #[cfg(feature = "web")]
        crate::web::forwarded::WalkError,
        #[cfg(feature = "extract")]
        crate::web::extract::PathError,
        #[cfg(feature = "tls")]
        crate::tls::Wrong;
    whole:
        ConnectionError,
        ListenerError,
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
        straumr_tls::tls::Error;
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
    #[cfg(any(windows, test))]
    if let Some(crate::blocking::endpoint::WakeError(source)) = error.downcast_ref() {
        return Some(Known::Around("WakeError", source));
    }
    #[cfg(feature = "web")]
    if let Some(Kept(source)) = error.downcast_ref() {
        return Some(Known::Around("Kept", source));
    }
    #[cfg(feature = "web")]
    if let Some(crate::web::outbox::Failure(source)) = error.downcast_ref() {
        return Some(Known::Around("Failure", source));
    }
    let known = plain(error)
        .or_else(|| straumr_http_core::known(error))
        .or_else(|| straumr_time::known(error));
    #[cfg(feature = "tls")]
    let known = known.or_else(|| straumr_tls::known(error));
    known
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nobody may ask it for anything but its kind.
    struct Foreign;
    impl fmt::Debug for Foreign {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            panic!("a foreign Debug was asked");
        }
    }
    impl fmt::Display for Foreign {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            panic!("a foreign Display was asked");
        }
    }
    impl Error for Foreign {}
    fn foreign() -> io::Error {
        io::Error::new(io::ErrorKind::NotFound, Foreign)
    }

    #[test]
    fn registration_errors_quote_the_input_only_when_printed_directly() {
        use crate::{Method, router::Router};

        let mut router = Router::default();
        let input = "/private\n";
        let route = router.try_insert(Method::GET, input, ()).unwrap_err();
        let prefix = router.try_mount(input, Router::default()).unwrap_err();
        let mut child = Router::default();
        child.insert(Method::GET, "/:id", ());
        let mounted = router.try_mount("/private/:id", child).unwrap_err();

        for error in [&route as &dyn Error, &prefix, &mounted] {
            for text in [error.to_string(), format!("{error:?}")] {
                assert!(text.contains("private"), "{text}");
                assert!(!text.contains('\n'), "{text}");
            }
        }
        for error in [
            io::Error::other(route),
            io::Error::other(prefix),
            io::Error::other(mounted),
        ] {
            let ended = Failed::application(error).ended(Phase::Response);
            let text = format!("{ended:?}");
            assert!(!text.contains("private"), "{text}");
        }
    }

    #[test]
    fn a_foreign_error_is_not_asked_for_its_text() {
        let body = BodyError::Io(Arc::new(foreign()));
        for nested in [foreign(), body.clone().into()] {
            let ended = Failed::application(nested).ended(Phase::Response);
            let text = format!("{ended:?} {ended} {body:?} {body}");
            assert!(text.contains("NotFound"), "{text}");
        }
        assert!(body.source().unwrap().downcast_ref::<io::Error>().is_some());
    }

    /// The kind and the payload are the application's to choose, and mean
    /// nothing about the connection there.
    #[test]
    fn who_said_it_decides_whose_it_was() {
        for error in [
            || io::Error::from(io::ErrorKind::TimedOut),
            || Cancelled::Forced.into(),
            || io::ErrorKind::ConnectionReset.into(),
        ] {
            assert_eq!(
                Failed::application(error()).cause,
                FailureCause::Application
            );
            assert_ne!(Failed::wire(error()).cause, FailureCause::Application);
        }
        #[cfg(feature = "web")]
        {
            let body = BodyError::Malformed(PeerError::UnexpectedEof);
            let cause = FailureCause::Malformed(PeerError::UnexpectedEof);
            assert_eq!(Failed::handler(body.clone().into()).cause, cause);
            // A reply's source that fails with it had it from somewhere else.
            let source = Failed::application(body.into());
            assert_eq!(source.cause, FailureCause::Application);
        }
    }

    #[test]
    fn a_half_close_differs_from_a_lost_socket() {
        use io::ErrorKind;
        for kind in [
            ErrorKind::BrokenPipe,
            ErrorKind::NotConnected,
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
        ] {
            assert!(is_gone(kind));
        }
        assert!(!is_gone(ErrorKind::UnexpectedEof));
        assert!(!is_gone(ErrorKind::TimedOut));
    }

    /// Both have the kind of a connection that the client has cut off.
    #[test]
    fn neither_a_timeout_nor_this_servers_own_end_is_a_departure() {
        use io::ErrorKind::{
            BrokenPipe, ConnectionAborted, ConnectionReset, NotConnected, PermissionDenied,
            TimedOut, UnexpectedEof, WouldBlock,
        };
        let leaves = |error| Failed::wire(error).departure();
        for kind in [BrokenPipe, ConnectionAborted, ConnectionReset, NotConnected] {
            assert_eq!(leaves(kind.into()), Some(kind));
            assert!(goodbye(Err(kind.into())).is_ok());
        }
        assert_eq!(leaves(UnexpectedEof.into()), Some(ConnectionAborted));
        for kind in [TimedOut, WouldBlock] {
            let over = || straumr_time::over(kind.into());
            assert_eq!(over().kind(), ConnectionAborted);
            assert_eq!(
                goodbye(Err(over())).unwrap_err().cause,
                FailureCause::Timeout
            );
        }
        for error in [
            CutShort.into(),
            Cancelled::Forced.into(),
            Cancelled::DrainExpired.into(),
            Cancelled::ConnectionDeadline.into(),
            crate::time::expired(),
            io::Error::from(PermissionDenied),
        ] {
            assert!(goodbye(Err(error)).is_err());
        }
        #[cfg(feature = "tls")]
        for (verdict, left) in [
            (straumr_tls::tls::Error::BadRecordMac, false),
            (straumr_tls::tls::Error::Truncated, true),
        ] {
            let error = io::Error::new(UnexpectedEof, verdict);
            assert_eq!(leaves(error).is_some(), left);
        }
        // What the client gave as its reason stays with it.
        #[cfg(feature = "web")]
        {
            let cancel = ResetCause::Peer(straumr_http_core::h2::ErrorCode::CANCEL);
            let failed = departed(io::Error::other(cancel));
            assert_eq!(failed.departure(), Some(ConnectionReset));
            assert!(failed.error.get_ref().unwrap().is::<ResetCause>());
        }
    }

    #[test]
    fn shutdown_only_hides_interrupted_handshakes() {
        let reset = Failed::wire(io::ErrorKind::ConnectionReset.into());
        assert!(reset.handshake_interrupted(true));
        assert!(!reset.handshake_interrupted(false));
        assert!(Failed::wire(CutShort.into()).handshake_interrupted(false));
        for reason in [Cancelled::DrainExpired, Cancelled::Forced] {
            assert!(Failed::from(reason).handshake_interrupted(true));
            assert!(Failed::wire(reason.into()).handshake_interrupted(true));
        }
        let late = Failed::from(Cancelled::ConnectionDeadline);
        assert!(!late.handshake_interrupted(true));
        assert!(!Failed::internal(io::Error::other("setup")).handshake_interrupted(true));
    }

    /// By what the operation said and not by its kind, which others have too.
    #[test]
    fn only_the_servers_own_cut_is_no_failure() {
        assert!(Failed::wire(CutShort.into()).cut_short());
        for error in [
            io::Error::from(io::ErrorKind::ConnectionAborted),
            io::ErrorKind::ConnectionReset.into(),
            Cancelled::Forced.into(),
            foreign(),
        ] {
            assert!(!Failed::wire(error).cut_short());
        }
    }

    /// What can be the doing of a server that has called the connection back is
    /// taken for that, and for nothing of the kind if it has not.
    #[test]
    fn only_what_the_server_cannot_have_caused_outlives_its_call() {
        #[cfg(unix)]
        let [reset, dead] = [rustix::io::Errno::CONNRESET, rustix::io::Errno::TIMEDOUT]
            .map(rustix::io::Errno::raw_os_error);
        #[cfg(windows)]
        let [reset, dead] = [10054, 10060];
        let cut = |error: io::Error, called| {
            cut_short(&settle(Err::<(), _>(error), || called).unwrap_err())
        };
        for own in [
            || crate::time::expired(),
            || Cancelled::Forced.into(),
            || Cancelled::ConnectionDeadline.into(),
        ] {
            assert!(cut(own(), true) && !cut(own(), false));
        }
        let system = io::Error::from_raw_os_error;
        assert!(cut(system(reset), true) && !cut(system(reset), false));
        assert!(!cut(system(dead), true));
        #[cfg(feature = "tls")]
        for verdict in [
            straumr_tls::tls::Error::BadRecordMac,
            straumr_tls::tls::Error::Truncated,
        ] {
            assert!(!cut(io::Error::other(verdict), true));
        }
        // Input that came with it is not served any more, nor is its end one.
        for n in [0, 1] {
            assert!(cut_short(&settle(Ok(n), || true).unwrap_err()));
            assert_eq!(settle(Ok(n), || false).unwrap(), n);
        }
    }

    /// Whether or not the other side still has it.
    #[cfg(feature = "web")]
    #[test]
    fn a_kept_error_is_recognised_the_same_whoever_holds_it() {
        let cancel = ResetCause::Peer(straumr_http_core::h2::ErrorCode::CANCEL);
        let reset = |e: &io::Error| e.get_ref().and_then(|e| e.downcast_ref()).copied();
        let shared: [fn() -> io::Error; 6] = [
            || {
                let code = straumr_http_core::h2::ErrorCode::CANCEL;
                io::Error::new(io::ErrorKind::ConnectionReset, ResetCause::Peer(code))
            },
            crate::time::expired,
            || io::Error::other(crate::UsageError::BodyLengthMismatch),
            || BodyError::TooLarge.into(),
            || Cancelled::Forced.into(),
            || io::Error::from_raw_os_error(2),
        ];
        for make in shared {
            for held in [false, true] {
                let kept = Kept::new(make());
                let told = held.then(|| kept.clone());
                let error = kept.into_error();
                assert_eq!(error.kind(), make().kind());
                assert_eq!(error.raw_os_error(), make().raw_os_error());
                let usage = |e: &io::Error| {
                    e.get_ref()
                        .and_then(|e| e.downcast_ref::<crate::UsageError>())
                        .copied()
                };
                assert_eq!(usage(&error), usage(&make()));
                assert_eq!(reset(&error), reset(&make()));
                assert!(reset(&error).is_none_or(|cause: ResetCause| cause == cancel));
                assert_eq!(
                    crate::time::is_expired(&error),
                    crate::time::is_expired(&make())
                );
                assert_eq!(FailureCause::wire(&error), FailureCause::wire(&make()));
                assert_eq!(
                    format!("{:?}", shown(&error)),
                    format!("{:?}", shown(&make()))
                );
                assert_eq!(
                    BodyError::of(&error).is_some(),
                    BodyError::of(&make()).is_some()
                );
                assert_eq!(
                    crate::time::cancelled(&error),
                    crate::time::cancelled(&make())
                );
                drop(told);
            }
        }
        // With any code it is the client's doing, and breaks no rule.
        let cancelled = FailureCause::wire(&io::Error::other(cancel));
        let left = Cancelled::PeerDisconnected(io::ErrorKind::ConnectionReset);
        assert_eq!(cancelled, FailureCause::Cancelled(left));
        assert!(format!("{:?}", shown(&io::Error::other(cancel))).contains("CANCEL"));

        let kept = Kept::new(io::Error::new(io::ErrorKind::WouldBlock, Foreign));
        let told = kept.told();
        assert_eq!(told.kind(), io::ErrorKind::Other);
        assert!(format!("{told} {told:?}").contains("WouldBlock"));
        let source = told.get_ref().unwrap().source().unwrap();
        let source = source.downcast_ref::<io::Error>().unwrap();
        assert!(source.get_ref().unwrap().is::<Foreign>());
    }

    #[cfg(feature = "web")]
    fn both_sides(error: io::Error) -> [io::Error; 2] {
        let kept = Kept::new(error);
        let told = kept.told();
        // Whoever holds it on, the other side has something else.
        let _holds = kept.clone();
        [told, kept.into_error()]
    }

    #[cfg(feature = "web")]
    #[test]
    fn what_is_copied_is_the_payload_on_both_sides() {
        fn check<T: Error + Send + Sync + 'static>(error: T) {
            let text = format!("{error:?}");
            for side in both_sides(io::Error::new(io::ErrorKind::WouldBlock, error)) {
                assert_eq!(side.kind(), io::ErrorKind::Other);
                let payload = side.get_ref().unwrap();
                assert!(payload.is::<T>(), "{text}: {side:?}");
                assert_eq!(format!("{payload:?}"), text);
                assert!(format!("{:?}", shown(&side)).contains(&text), "{text}");
            }
        }
        check(BodyError::TooLarge);
        check(ContentError {
            format: Format::Json,
            malformed: true,
            position: None,
        });
        check(Cancelled::Forced);
        check(CutShort);
        check(crate::HandoffRefused);
        check(crate::InvalidSetting::NoListener);
        check(crate::blocking::BufferedFinalRequired);
        check(crate::time::Expired);
        check(Http2Error::ResetsSpent);
        check(Silent);
        check(crate::web::NoWorker::Full);
        check(crate::web::Refusal::from(crate::web::NoWorker::Full));
        check(crate::UsageError::BodyLengthMismatch);
        #[cfg(feature = "tls")]
        check(straumr_tls::tls::Error::BadRecordMac);
    }

    /// It is there as the cause, and sharing it again puts nothing between.
    #[cfg(feature = "web")]
    #[test]
    fn what_cannot_be_copied_is_the_cause_and_shown() {
        let whole = || ListenerError::wrap(3, "accept", foreign());
        let [told, reported] = both_sides(whole());
        let [again, _] = both_sides(told);
        for side in [reported, again] {
            assert!(format!("{:?}", shown(&side)).contains("ListenerError"));
            let kept = side.get_ref().unwrap();
            assert!(kept.is::<Kept>());
            let original = kept.source().unwrap().downcast_ref::<io::Error>().unwrap();
            assert!(original.get_ref().unwrap().is::<ListenerError>());
        }
    }

    /// By everybody who asks what has happened, however often it was shared.
    #[cfg(feature = "web")]
    #[test]
    fn a_shared_error_says_what_happened() {
        let shared = |error| {
            let [told, _] = both_sides(error);
            let [_, again] = both_sides(told);
            again
        };
        let cut = Failed::wire(shared(CutShort.into()));
        assert!(cut.cut_short() && cut.departure().is_none());

        let over = |error| shared(straumr_time::over(error));
        let late = Failed::wire(over(io::ErrorKind::TimedOut.into()));
        assert_eq!(late.cause, FailureCause::Timeout);
        assert!(late.departure().is_none());
        // What is behind the end of a stream is not what ended this wait.
        let expired = over(crate::time::expired());
        assert!(!crate::time::is_expired(&expired));
        assert!(!crate::exchange::phase_timeout(&expired));
        let deadline = Failed::wire(over(Cancelled::ConnectionDeadline.into()));
        assert_eq!(deadline.cause, FailureCause::Timeout);

        for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::Interrupted] {
            let foreign = shared(io::Error::new(kind, Foreign));
            assert_eq!(foreign.kind(), io::ErrorKind::Other);
            assert_eq!(unshared(&foreign).kind(), kind);
        }
    }

    /// What has gone through TLS, with the sharing above it and below.
    #[cfg(all(feature = "web", feature = "tls"))]
    #[test]
    fn a_shared_error_of_the_transport_says_what_happened() {
        use std::io::Read;
        use straumr_base::Lock;
        use straumr_tls::{
            TlsStream,
            tls::{ClientConfig, ClientPolicy, Connection, RootCertStore, Trust},
        };
        /// Reads fail with the error, once there is one.
        struct Fails(std::net::TcpStream, Arc<Lock<Option<io::Error>>>);
        impl Read for Fails {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let failed = self.1.lock().take();
                failed.map_or_else(|| self.0.read(buf), Err)
            }
        }
        impl io::Write for Fails {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.0.write(data)
            }
            fn flush(&mut self) -> io::Result<()> {
                self.0.flush()
            }
        }
        let identity = crate::tls::Identity::self_signed(&["localhost"]).unwrap();
        let mut roots = RootCertStore::new();
        roots.add_pem(&identity.certificate_pem()).unwrap();
        let client = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
            .server_name("localhost")
            .build()
            .unwrap();
        let acceptor = crate::tls::Acceptor::new(identity).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        // What a stream says once its transport has failed like this after the handshake.
        let through = |error: io::Error| {
            std::thread::scope(|scope| {
                let peer = scope.spawn(|| {
                    let tcp = std::net::TcpStream::connect(address).unwrap();
                    TlsStream::new(tcp, Connection::client(&client).unwrap()).unwrap()
                });
                let fails = Arc::new(Lock::new(None));
                let tcp = Fails(listener.accept().unwrap().0, Arc::clone(&fails));
                let mut stream = TlsStream::new(tcp, acceptor.connection(false)).unwrap();
                let _peer = peer.join().unwrap();
                *fails.lock() = Some(error);
                stream.read(&mut [0]).unwrap_err()
            })
        };
        let forced = || io::Error::from(Cancelled::Forced);
        assert!(straumr_tls::transport_error(&through(forced())).is_some());
        for side in both_sides(through(forced())) {
            assert_eq!(crate::time::cancelled(&side), Some(Cancelled::Forced));
            assert_eq!(
                FailureCause::wire(&side),
                FailureCause::Cancelled(Cancelled::Forced)
            );
        }
        for side in both_sides(through(CutShort.into())) {
            assert!(cut_short(&side));
        }
        let over = || straumr_time::over(io::ErrorKind::TimedOut.into());
        for side in both_sides(over()) {
            assert_eq!(FailureCause::wire(&through(side)), FailureCause::Timeout);
        }
        // Another stream's TLS is not looked into.
        let twice = through(through(forced()));
        assert_eq!(crate::time::cancelled(&twice), None);
    }

    /// An application can take the payload out. What it says with that is its own.
    #[cfg(feature = "web")]
    #[test]
    fn the_payload_of_a_shared_error_does_not_speak_for_another() {
        let [told, _] = both_sides(io::Error::new(io::ErrorKind::BrokenPipe, Foreign));
        assert!(goodbye(Err(told)).is_ok());
        let [told, _] = both_sides(io::Error::new(io::ErrorKind::BrokenPipe, Foreign));
        let other = io::Error::new(io::ErrorKind::InvalidData, told.into_inner().unwrap());
        assert_eq!(unshared(&other).kind(), io::ErrorKind::InvalidData);
        assert!(goodbye(Err(other)).is_err());
    }
}
