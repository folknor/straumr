//! Whose failure it was. Every operation that can fail says so itself, and the
//! answer travels beside the error to whoever reports it: neither the kind of
//! an error nor what is behind it tells the client's connection from a database
//! of the application's.
#[cfg(any(
    feature = "json",
    feature = "form",
    feature = "multipart",
    feature = "extract"
))]
use crate::content::*;
pub use crate::model::ServerPhase as Phase;
use crate::time::{Budget, Halt, Transfer};
use crate::{FinalStatus, HttpRule};
use std::{error::Error, fmt, io, sync::Arc};
use straumr_base::Shown;
use straumr_host::stream::lasting;
#[cfg(feature = "h2")]
use straumr_http_core::h2::conn::{ConnError, Rejection, ResetCause};

/// What can fail while receiving a request, before interpreting its content.
#[derive(Clone)]
#[non_exhaustive]
pub enum ReceiveError {
    Timeout(UploadLimit),
    TooLarge,
    Peer(HttpRule),
    Io(straumr_base::Shared<io::Error>),
    Invariant,
}
#[cfg(feature = "web")]
/// Why a request body could not be had. It is the direct payload of every
/// [`io::Error`] that reading a `web::Body` gives, see [`of`](Self::of), and a body
/// that has failed fails the same way again.
///
/// As a reply it gives its [`status`](Self::status). `NoThread` is no failure of
/// the request there but a `web::Refusal`.
#[derive(Clone)]
#[non_exhaustive]
pub enum BodyError {
    /// An error receiving the bytes themselves.
    Receive(ReceiveError),
    /// The one-based part being read, or None before the first delimiter.
    #[cfg(feature = "multipart")]
    MultipartLimit {
        part: Option<std::num::NonZeroUsize>,
        limit: MultipartLimit,
    },
    /// The `content-type` of the request is missing, malformed, no UTF-8, there twice, or
    /// that of something else than the handler asked for. Nothing was read for that, so the
    /// handler can still ask for another format.
    #[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
    UnsupportedType(DeclarationError),
    /// The `content-encoding` of the request names a coding, such as gzip. This server decodes
    /// none, so whoever took the bytes for the content would get it wrong. Nothing was read for
    /// that. See `web::Route::any_content_coding`.
    #[cfg(feature = "web")]
    UnsupportedCoding,
    /// It is not what the handler asked for. JSON and forms are judged once
    /// all of it is there, and a multipart form as it comes. The error says whether it was
    /// [malformed](ContentError::is_malformed). A query or a path that is not what the
    /// handler asked for turns into this as well, on its way to a reply.
    #[cfg(any(
        feature = "json",
        feature = "form",
        feature = "multipart",
        feature = "extract"
    ))]
    Content(ContentError),
    /// This server does not hand it out: the request was refused at its head,
    /// or its reply is over since, sent or broken off. Or the application has
    /// taken it already, as `web::Request::json` does. The client is not at fault.
    #[cfg(feature = "web")]
    Unavailable,
    /// The system gave this server no thread to wait for the client on.
    #[cfg(feature = "web")]
    NoThread(straumr_base::Shared<io::Error>),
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

#[cfg(feature = "web")]
impl From<ReceiveError> for BodyError {
    fn from(error: ReceiveError) -> Self {
        Self::Receive(error)
    }
}
#[cfg(feature = "web")]
impl From<HttpRule> for BodyError {
    fn from(error: HttpRule) -> Self {
        Self::Receive(error.into())
    }
}
impl From<HttpRule> for ReceiveError {
    fn from(error: HttpRule) -> Self {
        Self::Peer(error)
    }
}

/// What a client is told if this server is out of threads, workers or places. It may try
/// again. The web layer makes this answer from a `web::Refusal` alone, which keeps the reason,
/// also for a [`BodyError::NoThread`].
#[cfg(feature = "web")]
pub(crate) const NO_CAPACITY: FinalStatus = FinalStatus::SERVICE_UNAVAILABLE;

impl ReceiveError {
    /// The failure of a body, if that is what `error` says itself. What only
    /// has one among its causes may have failed on something else, and what an
    /// adapter makes up, as `read_exact` does behind a good end, has none.
    pub fn of(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }

    /// The callback response for this failure.
    pub fn response(&self) -> crate::Response {
        crate::Response::new(self.status())
    }
    pub fn status(&self) -> FinalStatus {
        match self {
            Self::Timeout(_) => FinalStatus::REQUEST_TIMEOUT,
            Self::TooLarge => FinalStatus::CONTENT_TOO_LARGE,
            Self::Peer(error) => crate::RefusalStatus::for_request(*error).into(),
            Self::Io(_) => FinalStatus::BAD_REQUEST,
            Self::Invariant => FinalStatus::INTERNAL_SERVER_ERROR,
        }
    }

    /// The kind of the [`io::Error`] this turns into. None of them means that
    /// the read can be tried again.
    pub fn io_kind(&self) -> io::ErrorKind {
        match self {
            Self::Timeout(_) => io::ErrorKind::TimedOut,
            Self::TooLarge | Self::Peer(_) => io::ErrorKind::InvalidData,
            Self::Io(error) => lasting(error.kind()),
            Self::Invariant => io::ErrorKind::Other,
        }
    }

    pub(crate) fn cause(&self) -> FailureCause {
        match self {
            Self::Timeout(_) => FailureCause::Timeout,
            Self::TooLarge => FailureCause::Limit,
            Self::Peer(error) => FailureCause::Peer(*error),
            Self::Io(error) => FailureCause::wire(error),
            Self::Invariant => FailureCause::Invariant,
        }
    }
}
impl fmt::Debug for ReceiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout(limit) => f.debug_tuple("Timeout").field(limit).finish(),
            Self::TooLarge => f.write_str("TooLarge"),
            Self::Peer(error) => f.debug_tuple("Peer").field(error).finish(),
            Self::Io(error) => f.debug_tuple("Io").field(&Shown::new(&**error)).finish(),
            Self::Invariant => f.write_str("Invariant"),
        }
    }
}
impl fmt::Display for ReceiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Timeout(UploadLimit::Total) => "the request body took too long",
            Self::Timeout(UploadLimit::Progress) => "the request body stalled",
            Self::TooLarge => "the request body is larger than the application takes",
            Self::Peer(HttpRule::OverLimit(_)) => "the request body is over a limit of this server",
            Self::Peer(_) => "the request body breaks HTTP",
            Self::Io(_) => "the request body was cut off before its end",
            Self::Invariant => "the server lost track of the request body",
        })
    }
}
impl Error for ReceiveError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Peer(error) => Some(error),
            Self::Io(error) => Some(&**error),
            Self::Timeout(_) | Self::TooLarge | Self::Invariant => None,
        }
    }
}
impl straumr_base::QuotesNobody for ReceiveError {}
impl From<ReceiveError> for io::Error {
    fn from(error: ReceiveError) -> Self {
        Self::new(error.io_kind(), error)
    }
}

#[cfg(feature = "web")]
impl BodyError {
    /// The failure of a body, if that is what `error` says itself. What only
    /// has one among its causes may have failed on something else, and what an
    /// adapter makes up, as `read_exact` does behind a good end, has none.
    pub fn of(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }

    /// The response to a body failure. RFC 9110 section 12.5.3 calls for
    /// Accept-Encoding on a 415 for the coding and on no other 415.
    /// Web handlers should return the error directly to retain its cause.
    pub fn response(&self) -> crate::Response {
        let response = crate::Response::new(self.status());
        #[cfg(feature = "web")]
        if matches!(self, Self::UnsupportedCoding) {
            return response.header(
                "accept-encoding",
                straumr_http_core::ContentCoding::Identity.token(),
            );
        }
        response
    }

    /// The status that says whose fault it was: 400, 408, 413, 415 or what the
    /// [`HttpRule`] has for the client, 503 if there was no thread, and 500
    /// for the rest.
    pub fn status(&self) -> FinalStatus {
        match self {
            Self::Receive(error) => error.status(),
            #[cfg(feature = "multipart")]
            Self::MultipartLimit { .. } => FinalStatus::CONTENT_TOO_LARGE,
            #[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
            Self::UnsupportedType(_) => FinalStatus::UNSUPPORTED_MEDIA_TYPE,
            #[cfg(feature = "web")]
            Self::UnsupportedCoding => FinalStatus::UNSUPPORTED_MEDIA_TYPE,
            #[cfg(any(
                feature = "json",
                feature = "form",
                feature = "multipart",
                feature = "extract"
            ))]
            Self::Content(_) => FinalStatus::BAD_REQUEST,
            #[cfg(feature = "web")]
            Self::NoThread(_) => NO_CAPACITY,
            #[cfg(feature = "web")]
            Self::Unavailable => FinalStatus::INTERNAL_SERVER_ERROR,
        }
    }

    /// The kind of the [`io::Error`] this turns into. None of them means that
    /// the read can be tried again.
    pub fn io_kind(&self) -> io::ErrorKind {
        match self {
            Self::Receive(error) => error.io_kind(),
            #[cfg(feature = "multipart")]
            Self::MultipartLimit { .. } => io::ErrorKind::InvalidData,
            #[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
            Self::UnsupportedType(_) => io::ErrorKind::InvalidData,
            #[cfg(feature = "web")]
            Self::UnsupportedCoding => io::ErrorKind::InvalidData,
            #[cfg(any(
                feature = "json",
                feature = "form",
                feature = "multipart",
                feature = "extract"
            ))]
            Self::Content(_) => io::ErrorKind::InvalidData,
            #[cfg(feature = "web")]
            Self::Unavailable => io::ErrorKind::UnexpectedEof,
            #[cfg(feature = "web")]
            Self::NoThread(_) => io::ErrorKind::Other,
        }
    }

    pub(crate) fn cause(&self) -> FailureCause {
        match self {
            Self::Receive(error) => error.cause(),
            #[cfg(feature = "multipart")]
            Self::MultipartLimit { .. } => FailureCause::Limit,
            #[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
            Self::UnsupportedType(_) => FailureCause::Content,
            #[cfg(feature = "web")]
            Self::UnsupportedCoding => FailureCause::Content,
            #[cfg(any(
                feature = "json",
                feature = "form",
                feature = "multipart",
                feature = "extract"
            ))]
            Self::Content(_) => FailureCause::Content,
            #[cfg(feature = "web")]
            Self::Unavailable => FailureCause::Application,
            #[cfg(feature = "web")]
            Self::NoThread(_) => FailureCause::Internal,
        }
    }
}
#[cfg(feature = "web")]
impl fmt::Debug for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Receive(error) => fmt::Debug::fmt(error, f),
            #[cfg(feature = "multipart")]
            Self::MultipartLimit { part, limit } => f
                .debug_struct("MultipartLimit")
                .field("part", part)
                .field("limit", limit)
                .finish(),
            #[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
            Self::UnsupportedType(format) => {
                f.debug_tuple("UnsupportedType").field(format).finish()
            }
            #[cfg(feature = "web")]
            Self::UnsupportedCoding => f.write_str("UnsupportedCoding"),
            #[cfg(any(
                feature = "json",
                feature = "form",
                feature = "multipart",
                feature = "extract"
            ))]
            Self::Content(error) => f.debug_tuple("Content").field(error).finish(),
            #[cfg(feature = "web")]
            Self::Unavailable => f.write_str("Unavailable"),
            #[cfg(feature = "web")]
            Self::NoThread(error) => f
                .debug_tuple("NoThread")
                .field(&Shown::new(&**error))
                .finish(),
        }
    }
}
#[cfg(feature = "web")]
impl fmt::Display for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Receive(error) => return fmt::Display::fmt(error, f),
            #[cfg(feature = "multipart")]
            Self::MultipartLimit { part, limit } => {
                write!(f, "multipart limit {limit:?} exceeded")?;
                return match part {
                    Some(n) => write!(f, " at part {n}"),
                    None => f.write_str(" before the first part"),
                };
            }

            #[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
            Self::UnsupportedType(_) => {
                "the request does not declare its body as the type that the application takes"
            }
            #[cfg(feature = "web")]
            Self::UnsupportedCoding => {
                "the request body is in a content coding, which the application does not take"
            }
            #[cfg(any(
                feature = "json",
                feature = "form",
                feature = "multipart",
                feature = "extract"
            ))]
            Self::Content(_) => "the request does not have the content that the application takes",
            #[cfg(feature = "web")]
            Self::Unavailable => "the request body is not available any more",
            #[cfg(feature = "web")]
            Self::NoThread(_) => "there is no thread to wait for the request body",
        })
    }
}
#[cfg(feature = "web")]
impl Error for BodyError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Receive(error) => error.source(),
            #[cfg(feature = "multipart")]
            Self::MultipartLimit { .. } => None,
            #[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
            Self::UnsupportedType(_) => None,
            #[cfg(feature = "web")]
            Self::UnsupportedCoding => None,
            #[cfg(any(
                feature = "json",
                feature = "form",
                feature = "multipart",
                feature = "extract"
            ))]
            Self::Content(error) => Some(error),
            #[cfg(feature = "web")]
            Self::NoThread(error) => Some(&**error),
            #[cfg(feature = "web")]
            Self::Unavailable => None,
        }
    }
}
#[cfg(feature = "web")]
impl straumr_base::QuotesNobody for BodyError {}
#[cfg(feature = "web")]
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
    #[cfg(feature = "h2")]
    PeerReset(straumr_http_core::h2::ErrorCode),
}
impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DrainExpired => "the server has stopped and waits no longer",
            Self::Forced => "the server was aborted",
            Self::Abandoned => "the application abandoned the exchange",
            Self::ConnectionDeadline => "the time of the connection is up",
            #[cfg(feature = "h2")]
            Self::PeerReset(_) => "the client reset the stream",
            Self::ProbeFailed(_) => "the disconnect check failed",
            Self::InputEnded | Self::PeerDisconnected(_) => "the client has left",
        })
    }
}
impl Error for Cancelled
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for Cancelled {}
impl Cancelled {
    pub(crate) fn kind(self) -> io::ErrorKind {
        match self {
            Cancelled::ConnectionDeadline => io::ErrorKind::TimedOut,
            Cancelled::PeerDisconnected(kind) | Cancelled::ProbeFailed(kind) => kind,
            #[cfg(feature = "h2")]
            Cancelled::PeerReset(_) => io::ErrorKind::ConnectionReset,
            Cancelled::Abandoned | Cancelled::InputEnded => io::ErrorKind::ConnectionAborted,
            Cancelled::DrainExpired | Cancelled::Forced => io::ErrorKind::ConnectionAborted,
        }
    }
}
impl From<Cancelled> for io::Error {
    fn from(reason: Cancelled) -> Self {
        Self::new(reason.kind(), reason)
    }
}

/// What a client did wrong on an HTTP/2 connection, or too often.
#[cfg(feature = "h2")]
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
#[cfg(feature = "h2")]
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
#[cfg(feature = "h2")]
impl Error for Http2Error
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(match self {
            Self::Connection(error) => error,
            Self::Request(error) => error,
            Self::Stream(error) => error,
            Self::ResetsSpent => return None,
        })
    }
}
#[cfg(feature = "h2")]
impl straumr_base::QuotesNobody for Http2Error {}
#[cfg(feature = "h2")]
impl From<Http2Error> for io::Error {
    fn from(error: Http2Error) -> Self {
        Self::new(io::ErrorKind::InvalidData, error)
    }
}
#[cfg(feature = "h2")]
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
    Peer(HttpRule),
    /// The client broke HTTP/2, or a limit of it.
    #[cfg(feature = "h2")]
    Http2(Http2Error),
    /// The client sent content that the handler cannot use, or declared it as such.
    #[cfg(feature = "web")]
    Content,
    /// The client sent more than a limit of the application allows.
    Limit,
    /// The connection was ended, by this server or because the client left.
    Cancelled(Cancelled),
    /// Setting up the accepted socket failed before the handshake.
    Socket(straumr_host::failure::SocketFailure),
    /// The connection broke.
    Transport,
    /// TLS with the client failed, and how. The error beside it says it in full. A
    /// transport that was cut off is [`Transport`](Self::Transport).
    #[cfg(feature = "tls")]
    Tls(straumr_tls::model::TlsFailure),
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
impl From<HttpRule> for FailureCause {
    fn from(error: HttpRule) -> Self {
        Self::Peer(error)
    }
}
impl FailureCause {
    // Only the listener knows which socket failed. A handler or an
    // application stream can return an error of another connection.
    pub(crate) fn socket_setup(error: &io::Error) -> Self {
        match Self::wire(error) {
            Self::Transport if !straumr_host::failure::departed(error) => {
                straumr_host::failure::SocketError::of(error)
                    .map_or(Self::Transport, |step| Self::Socket(step.summary()))
            }
            other => other,
        }
    }
    /// What an operation on the client's connection said.
    pub(crate) fn wire(error: &io::Error) -> Self {
        // The client may cancel a request, with whatever code.
        #[cfg(feature = "h2")]
        if let Some(ResetCause::Peer(code)) = error.get_ref().and_then(|e| e.downcast_ref()) {
            return Self::Cancelled(Cancelled::PeerReset(*code));
        }
        #[cfg(feature = "h2")]
        if let Some(broken) = error.get_ref().and_then(|e| e.downcast_ref::<Http2Error>()) {
            return Self::Http2(*broken);
        }
        #[cfg(feature = "tls")]
        {
            use straumr_tls::StreamFailure;
            let error = unshared(error);
            if crate::tls::SelectionFault::is(error) {
                return Self::Internal;
            }
            match StreamFailure::of(error) {
                StreamFailure::Tls(tls) => return Self::Tls(tls.diagnostic()),
                StreamFailure::Wait(wait) if wait_timed_out(wait) => return Self::Timeout,
                failure if failure.local() => return Self::Internal,
                _ => {}
            }
        }
        // The system's own timeouts as well, and those that have ended a stream,
        // which go by another kind. Whether a read permits a 408 is
        // decided by the typed budget, since the socket may be dead.
        let said = crate::time::said(error);
        if straumr_host::stream::timed_out(said) {
            Self::Timeout
        } else {
            Self::Transport
        }
    }
}

// The wait callback may also stop the handshake for a recall.
#[cfg(feature = "tls")]
pub(crate) fn wait_timed_out(wait: &io::Error) -> bool {
    use straumr_host::stream::{AfterRead, after_read, timed_out};
    !matches!(after_read(wait), AfterRead::Recalled) && timed_out(wait)
}

/// Why a connection ended, from a driver that was given just that one. It
/// turns into its [`io::Error`].
#[non_exhaustive]
pub struct ConnectionError {
    /// What the connection was doing.
    pub phase: Phase,
    pub cause: FailureCause,
    pub error: straumr_base::IoCause,
}
impl fmt::Debug for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionError")
            .field("phase", &self.phase)
            .field("cause", &self.cause)
            .field("error", &self.error)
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
        })
    }
}
impl Error for ConnectionError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.error)
    }
}
impl straumr_base::QuotesNobody for ConnectionError {}
impl From<ConnectionError> for io::Error {
    fn from(ended: ConnectionError) -> Self {
        io::Error::new(ended.error.kind(), ended)
    }
}
impl ConnectionError {
    /// Discard the connection phase and classification explicitly.
    pub fn into_inner(self) -> io::Error {
        self.error.into_io()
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
    listener: crate::ListenerId,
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
        listener: crate::ListenerId,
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
    pub fn listener(&self) -> crate::ListenerId {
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
            .field("error", &Shown::new(&*self.error))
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
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.error)
    }
}
impl straumr_base::QuotesNobody for ListenerError {}

/// An error and whose it was, on the way to whoever reports it. There is no
/// conversion from an [`io::Error`] on purpose: each place that has one says
/// where it comes from.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct Failed(Box<Report>);

/// The read-only view of a failure. Only an origin can construct a Failed.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct Report {
    /// If that is not what the connection is doing by the time of the report.
    pub phase: Option<Phase>,
    pub cause: FailureCause,
    pub error: Halt,
}
impl crate::exchange::HeadFailure {
    pub fn failed(&self) -> Failed {
        match self {
            Self::Parse(e) => Failed::new(
                FailureCause::from(*e),
                io::Error::new(io::ErrorKind::InvalidData, *e),
            ),
            Self::Stalled => Failed::from(Halt::Budget(Budget::Head)),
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
pub(crate) type Loss = Halt<Kept>;
#[cfg(feature = "web")]
impl Loss {
    pub fn told(&self) -> io::Error {
        self.clone().map(|k| k.told().into()).into_error()
    }
    pub fn body(&self) -> BodyError {
        BodyError::Receive(ReceiveError::Io(match self {
            Self::Lost(k) => k.share(),
            _ => self.told().into(),
        }))
    }
}
#[cfg(feature = "web")]
pub(crate) struct Recorded(Option<Phase>, FailureCause, Loss);
#[cfg(feature = "web")]
impl Recorded {
    pub fn told(&self) -> io::Error {
        self.2.told()
    }
    pub fn restore(self) -> Failed {
        Failed(Box::new(Report {
            phase: self.0,
            cause: self.1,
            error: self.2.map(Kept::into_cause),
        }))
    }
}

impl Failed {
    pub fn into_error(self) -> io::Error {
        self.0.error.into_error()
    }
    #[cfg(feature = "web")]
    pub fn record(self) -> Recorded {
        Recorded(
            self.phase,
            self.cause,
            self.0.error.map(|e| Kept::new(e.into_io())),
        )
    }
    fn new(cause: FailureCause, error: io::Error) -> Self {
        Self::halt(cause, Halt::Lost(error.into()))
    }
    fn halt(cause: FailureCause, error: Halt) -> Self {
        Self(Box::new(Report {
            phase: (cause == FailureCause::Cancelled(Cancelled::ConnectionDeadline))
                .then_some(Phase::Connection),
            cause,
            error,
        }))
    }
    /// From preparing an accepted socket before handshake.
    pub fn socket_setup(error: io::Error) -> Self {
        Self::new(FailureCause::socket_setup(&error), error)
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
        let cause = crate::issues::HandlerError::of(&error)
            .body()
            .map_or(FailureCause::Application, BodyError::cause);
        Self::new(cause, error)
    }
    pub fn internal(error: io::Error) -> Self {
        Self::new(FailureCause::Internal, error)
    }
    pub fn at(mut self, phase: Phase) -> Self {
        if self.phase == Some(Phase::Connection) {
            return self;
        }
        self.0.phase = Some(phase);
        self
    }
    /// Pin the phase in which this ended the connection. If its time was up,
    /// that is the phase, whatever it was doing.
    pub fn during(self, phase: Phase) -> Self {
        self.at(phase)
    }
    /// Also `tell` whoever still reads a body that this has ended. Both sides
    /// get the same error.
    #[cfg(feature = "web")]
    pub fn shared(self, tell: impl FnOnce(&Loss)) -> Self {
        let record = self.record();
        tell(&record.2);
        record.restore()
    }
    /// Whether this server ended the operation itself, to stop or to give the
    /// place to another peer. What failed before that is no such thing, even
    /// if the connection has to go by the time somebody asks.
    pub fn cut_short(&self) -> bool {
        matches!(self.error, Halt::CalledBack)
    }
    /// Whether the time of the whole connection was up.
    pub fn is_deadline(&self) -> bool {
        self.cause == FailureCause::Cancelled(Cancelled::ConnectionDeadline)
    }
    /// How the client has left, if that is all this says. Neither a time that was up nor
    /// this server's own end of the wait is that, although a stream may say of
    /// both that the connection was aborted.
    pub fn departure(&self) -> Option<io::ErrorKind> {
        match self.cause {
            FailureCause::Cancelled(
                reason @ (Cancelled::PeerDisconnected(_) | Cancelled::InputEnded),
            ) => Some(reason.kind()),
            #[cfg(feature = "h2")]
            FailureCause::Cancelled(reason @ Cancelled::PeerReset(_)) => Some(reason.kind()),
            FailureCause::Transport if !self.cut_short() => {
                let Halt::Lost(error) = &self.error else {
                    return None;
                };
                match crate::time::said(error).kind() {
                    // TLS without a close_notify. Whoever leaves need not send one.
                    io::ErrorKind::UnexpectedEof => Some(io::ErrorKind::ConnectionAborted),
                    kind => {
                        straumr_host::failure::departed(crate::time::said(error)).then_some(kind)
                    }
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
            FailureCause::Transport | FailureCause::Socket(_) => !stands(&self.error),
            _ => false,
        };
        self.cut_short() || (stopping && by_stop)
    }
    pub fn ended(self, current: Phase) -> ConnectionError {
        ConnectionError {
            phase: self.phase.unwrap_or(current),
            cause: self.cause,
            error: self.into_error().into(),
        }
    }
}
impl From<Halt> for Failed {
    fn from(halt: Halt) -> Self {
        let cause = match &halt {
            #[cfg(feature = "web")]
            Halt::Budget(Budget::Source) => FailureCause::Application,
            Halt::Budget(_) => FailureCause::Timeout,
            Halt::CalledBack => FailureCause::Transport,
            Halt::Over(r) => FailureCause::Cancelled(*r),
            Halt::Lost(error) => FailureCause::wire(error),
        };
        Self::halt(cause, halt)
    }
}
impl From<Cancelled> for Failed {
    fn from(reason: Cancelled) -> Self {
        Self::halt(FailureCause::Cancelled(reason), Halt::Over(reason))
    }
}
/// Whoever gave the driver a connection has set it up so.
impl From<crate::InvalidSetting> for Failed {
    fn from(error: crate::InvalidSetting) -> Self {
        Self::application(error.into())
    }
}
impl From<ReceiveError> for Failed {
    fn from(error: ReceiveError) -> Self {
        Self::new(error.cause(), error.into())
    }
}
#[cfg(feature = "web")]
impl From<BodyError> for Failed {
    fn from(error: BodyError) -> Self {
        Self::new(error.cause(), error.into())
    }
}

/// What a look at the peer has found, where its end means that it has left. An
/// error that says anything else keeps its cause.
pub(crate) fn departed(halt: impl Into<Halt>) -> Failed {
    let failed = Failed::from(halt.into());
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
pub(crate) fn goodbye(result: Transfer<()>) -> Result<(), Failed> {
    match result.map_err(Failed::from) {
        Err(failed) if failed.departure().is_some() => Ok(()),
        result => result,
    }
}
/// Whether `error` is something that neither this server nor a clock can have
/// caused by ending the connection: the TLS driver panicked, TLS judged the input, or the
/// system says something else than that the socket has ended. Once this server
/// has shut a socket, the system can call it reset if the peer goes on sending,
/// and nobody can tell that from a reset by the peer.
pub(crate) fn stands(error: &Halt) -> bool {
    let Halt::Lost(error) = error else {
        return false;
    };
    #[cfg(feature = "tls")]
    {
        use straumr_tls::StreamFailure;
        let failure = StreamFailure::of(unshared(error));
        if failure.tls().is_some() || matches!(failure, StreamFailure::EarlierPanic) {
            return true;
        }
    }
    let error = crate::time::said(error);
    straumr_host::failure::raw_os_error(error).is_some() && !straumr_host::failure::departed(error)
}
/// What a read of a head comes to on a socket that this server may have shut.
/// Ask last, after every look at a clock: if the server has called the
/// connection back by then, that is what ended the read, whatever it says, be
/// it that a time is up. Only an error that [`stands`] is told all the same.
pub(crate) fn settle<T>(read: Transfer<T>, called_back: impl FnOnce() -> bool) -> Transfer<T> {
    if read.as_ref().is_err_and(stands) || !called_back() {
        return read;
    }
    Err(Halt::CalledBack)
}
/// A driver invariant failed before the next operation could start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DriverFault {
    UnexpectedHead,
    #[cfg(feature = "h2")]
    UnexpectedResponse,
    #[cfg(all(unix, feature = "tokio", feature = "web"))]
    ListenerOwnerEnded,
    MissingTrailers,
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
impl fmt::Display for DriverFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnexpectedHead => "unexpected HTTP head state",
            #[cfg(feature = "h2")]
            Self::UnexpectedResponse => "server received a response event",
            #[cfg(all(unix, feature = "tokio", feature = "web"))]
            Self::ListenerOwnerEnded => "Unix listener owner ended during bind",
            Self::MissingTrailers => "trailer future ended without a result",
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
impl Error for DriverFault
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for DriverFault {}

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
impl Error for Silent
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
#[cfg(feature = "web")]
impl straumr_base::QuotesNobody for Silent {}
#[cfg(feature = "web")]
impl From<Silent> for Failed {
    fn from(_: Silent) -> Self {
        Failed::from(Halt::Budget(Budget::Source))
    }
}

/// An error that one side reports, while the other, which can lose or replace
/// it, has to be told as well.
#[cfg(feature = "web")]
#[derive(Clone)]
pub(crate) struct Kept(straumr_base::Shared<io::Error>);
#[cfg(feature = "web")]
impl Kept {
    pub fn new(error: io::Error) -> Self {
        Self(error.into())
    }
    pub fn share(&self) -> straumr_base::Shared<io::Error> {
        self.0.clone()
    }
    /// For the side that does not report it. An error that [`copied_types!`] lists has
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
        if kind == error.kind() && error.get_ref().is_none() {
            return kind.into();
        }
        if let Some(payload) = error.get_ref().and_then(|payload| copied(payload)) {
            return io::Error::new(kind, payload);
        }
        io::Error::new(kind, self.clone())
    }
    /// The original for the side that does, unless the other has it still.
    /// What the server recognises it by is the same then.
    pub fn into_cause(self) -> straumr_base::IoCause {
        self.0
            .try_into_cause()
            .unwrap_or_else(|shared| Self(shared).told().into())
    }
}
#[cfg(feature = "web")]
impl fmt::Debug for Kept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kept")
            .field("source", &Shown::new(&*self.0))
            .finish()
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
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.0)
    }
}
#[cfg(feature = "web")]
impl straumr_base::QuotesNobody for Kept {}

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

/// The error types that both sides have as the direct payload of their error, if two of them have
/// it. They can be cloned, and this server or its applications look for them.
///
/// Any other error is the source of a [`Kept`] on one side. So nothing may look for one of those in an
/// error that can have been shared. Most of this crate's that are not here hold what cannot be cloned.
///
/// Wrappers around an I/O error that can be anybody's are in [`copied`] itself.
#[cfg(feature = "web")]
macro_rules! copied_types {
    ($($(#[$if:meta])* $ty:ty),* $(,)?) => {
        pub(crate) fn copied_plain(error: &(dyn Error + 'static)) -> Option<Box<dyn Error + Send + Sync>> {
            $(
                $(#[$if])*
                if let Some(error) = error.downcast_ref::<$ty>() {
                    return Some(Box::new(error.clone()));
                }
            )*
            None
        }
    };
}
#[cfg(feature = "web")]
pub(crate) use copied_types;
#[cfg(feature = "web")]
copied_types! {
    #[cfg(unix)]
    crate::UnixBindError,
    ReceiveError,
    BodyError,
    Cancelled,
    crate::HandoffRefused,
    crate::InvalidSetting,
    crate::blocking::BufferedFinalRequired,
    #[cfg(feature = "h2")]
    Http2Error,
    Silent,
    DriverFault,
    // Of the crates below.
    crate::UsageError,
    #[cfg(feature = "h2")]
    ResetCause,
    #[cfg(feature = "tls")]
    straumr_tls::tls::Error,
    #[cfg(feature = "tls")]
    straumr_tls::tls::NotSigningKey,
}

/// A copy for whoever shares the error, see [`copied_types!`]. That of a wrapper holds the same
/// original, so sharing an error again adds nothing to its chain.
#[cfg(feature = "web")]
fn copied(error: &(dyn Error + 'static)) -> Option<Box<dyn Error + Send + Sync>> {
    if let Some(kept) = error.downcast_ref::<Kept>() {
        return Some(Box::new(kept.clone()));
    }
    if let Some(failure) = error.downcast_ref::<crate::blocking::outbox::Failure>() {
        return Some(Box::new(failure.clone()));
    }
    copied_plain(error).or_else(|| crate::issues::copied_plain(error))
}

#[cfg(test)]
mod tests;
