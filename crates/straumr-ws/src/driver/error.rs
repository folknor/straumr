//! What a driver says that has failed.

use std::{fmt, io};

use straumr_base::Shown;
use straumr_base::entropy::EntropyError;

use crate::engine::{InvalidControl, OutputLoss, SendRefusal, WsError};
use crate::opening::ConfigError;
use crate::opening::client::{NotOpened, PreparationError, Refusal, ResponseRejected};
use crate::opening::server::RequestRefusal;
use crate::transport::{IoOperation, TransportFailure};

/// Why a driver retired after a panic. This is the inner error of the I/O
/// error that later calls get, and the surviving half on Tokio.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverAborted {
    /// A poll unwound while the driver held the connection.
    Poll,
    /// The stream or the clock unwound out of a blocking call.
    Call,
    /// The clock panicked during a keepalive change.
    KeepaliveClock,
}

impl fmt::Display for DriverAborted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Poll => "a poll of the connection panicked",
            Self::Call => "a blocking call of the connection panicked",
            Self::KeepaliveClock => "the clock panicked during a keepalive change",
        })
    }
}

impl std::error::Error for DriverAborted
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for DriverAborted {}

/// Why a driver call ([`blocking`](crate::blocking) or `tokio`) failed.
///
/// # Examples
///
/// ```
/// use std::error::Error as _;
/// use straumr_ws::{Error, RequestRefusal, WsError};
///
/// let e = Error::from(WsError::InvalidUtf8);
/// assert_eq!(e.to_string(), "the WebSocket connection failed");
/// assert_eq!(e.source().unwrap().to_string(), "text is not valid UTF-8");
/// assert!(matches!(Error::from(RequestRefusal::Policy(straumr_ws::PolicyRefusal::Origin)), Error::Request(_)));
/// assert!(Error::from(std::io::Error::from(std::io::ErrorKind::TimedOut)).is_timeout());
/// ```
///
/// `Debug` shows of a stream's error only the [`io::ErrorKind`] if it was made
/// around some other error whose type does not promise to quote nobody, as
/// `straumr_base::QuotesNobody` does. It is all there in `source()`.
#[non_exhaustive]
pub enum Error {
    /// No live Tokio runtime with timers was available.
    Runtime,
    /// The stream failed. Every report of one failure holds the same error,
    /// so its cause is there each time. For one of `straumr_tls::TlsStream` ask
    /// `tls::Error::of`, or with the `dial` feature `Error::tls`.
    Io(IoFailure),
    /// The WebSocket connection failed.
    Protocol(WsError),
    /// A send was refused without changing the connection.
    Send(SendRefusal),
    /// A nonce or initial masking keys could not be obtained during setup.
    Setup(EntropyError),
    /// The server refused the request and attempted to write the refusal.
    Request(RequestRefusal),
    /// The client could not verify the server's response.
    Response(ResponseRejected),
    /// Invalid local handshake options.
    Config(ConfigError),
    /// The opening request could not be buffered.
    Allocation(crate::memory::AllocationFailed),
    /// The server sent a final HTTP response declining the upgrade.
    Refused(Refusal),
    /// The connection is closed, or closing after this end's Close: nothing
    /// more can be sent, or, from a receive, nothing more will arrive.
    Closed,
}

impl Error {
    /// Whether the driver retired after a panic, and where it happened.
    #[must_use]
    pub fn aborted(&self) -> Option<DriverAborted> {
        match self {
            Self::Io(e) => e.get_ref()?.downcast_ref::<DriverAborted>().copied(),
            _ => None,
        }
    }

    /// The TLS error that the stream itself reported, for a stream that runs TLS.
    /// Whose TLS that is only the stream knows: a dialled one says so in
    /// `tls_peer`, such as the proxy's for `ws` through an `https` proxy.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn tls(&self) -> Option<&straumr_tls::tls::Error> {
        match self {
            Self::Io(e) => straumr_tls::tls::Error::of(e),
            _ => None,
        }
    }

    /// Whether the stream timed out or would have blocked. The blocking driver
    /// can go on then: call a read, a flush or a finish again. A message being
    /// sent was accepted, so go on with
    /// [`flush`](crate::blocking::WebSocket::flush), since a second send can be
    /// a second message. See the [module](crate::blocking#timeouts).
    ///
    /// A timeout that ended an open connection is not one of these. It is
    /// [`ConnectionAborted`](io::ErrorKind::ConnectionAborted), with the
    /// timeout as its source. An opening that ran out of time answers true, and
    /// nothing is left to go on with.
    ///
    /// # Examples
    ///
    /// See [`Error`].
    #[must_use]
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Io(e) if is_timeout(e))
    }
}

/// How to continue after an interrupted operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resume {
    /// Retry the read. A recalled read supplies no evidence of silence.
    RetryRead,
    /// Output was accepted. Flush it without submitting the message again.
    FlushAccepted,
    /// Continue the same finish or shutdown call.
    Teardown,
    /// Start a new opening on a fresh stream.
    RestartOpening,
}

/// Why the driver yielded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptionCause {
    /// The stream would block or a deadline expired.
    Timeout,
    /// A server asked the session to return control.
    Recalled,
    /// The operation was deferred until another turn.
    Deferred,
}

/// Why a call stopped and how the caller can continue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interruption {
    /// The operation to try next.
    pub resume: Resume,
    /// What interrupted the operation.
    pub cause: InterruptionCause,
}

/// A transport failure, or what interrupted a call. Dereferencing borrows the original I/O error.
#[derive(Clone)]
pub struct IoFailure {
    /// Which operation failed.
    pub operation: IoOperation,
    /// The original error including any TLS or transport payload.
    pub source: straumr_base::Shared<io::Error>,
    interruption: Option<Interruption>,
}
impl std::ops::Deref for IoFailure {
    type Target = io::Error;
    fn deref(&self) -> &io::Error {
        &self.source
    }
}
impl fmt::Debug for IoFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoFailure")
            .field("operation", &self.operation)
            .field("cause", &Shown::new(&**self))
            .finish()
    }
}
impl From<TransportFailure> for IoFailure {
    fn from(TransportFailure { operation, source }: TransportFailure) -> Self {
        Self {
            operation,
            source,
            interruption: None,
        }
    }
}
/// What a connection that has lost its output says to later senders.
impl From<&OutputLoss> for Error {
    fn from(why: &OutputLoss) -> Self {
        match why {
            OutputLoss::Write(e) => Self::Io(e.clone().into()),
            OutputLoss::Stalled => WsError::WriteTimeout.into(),
            OutputLoss::Deadline => WsError::CloseTimeout.into(),
            OutputLoss::Transport => Self::Closed,
        }
    }
}
impl Error {
    pub(crate) fn transport(operation: IoOperation, e: io::Error) -> Self {
        Self::Io(TransportFailure::new(operation, e).into())
    }
    pub(crate) fn interrupted(
        operation: IoOperation,
        crate::driver::HandBack(e, cause): crate::driver::HandBack,
        resume: Resume,
    ) -> Self {
        let mut failure = IoFailure::from(TransportFailure::new(operation, e.into_io()));
        failure.interruption = Some(Interruption { resume, cause });
        Self::Io(failure)
    }
    /// How to resume an interrupted blocking call. Protocol deadlines are terminal.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Error, Resume};
    /// fn resume_output(error:&Error)->bool{
    ///  error.interruption().is_some_and(|i| i.resume == Resume::FlushAccepted)
    /// }
    /// ```
    #[must_use]
    pub fn interruption(&self) -> Option<Interruption> {
        match self {
            Self::Io(e) => e.interruption,
            _ => None,
        }
    }
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::transport(IoOperation::Other, e)
    }
}

impl From<WsError> for Error {
    fn from(e: WsError) -> Self {
        Self::Protocol(e)
    }
}

impl From<RequestRefusal> for Error {
    fn from(e: RequestRefusal) -> Self {
        Self::Request(e)
    }
}

impl From<ResponseRejected> for Error {
    fn from(e: ResponseRejected) -> Self {
        Self::Response(e)
    }
}

impl From<PreparationError> for Error {
    fn from(error: PreparationError) -> Self {
        match error {
            PreparationError::Config(e) => Self::Config(e),
            PreparationError::Allocation(e) => Self::Allocation(e),
            PreparationError::Setup(e) => Self::Setup(e),
        }
    }
}

impl From<NotOpened> for Error {
    fn from(error: NotOpened) -> Self {
        match error {
            NotOpened::Refused(refusal) => Self::Refused(refusal),
            NotOpened::Response(e) => Self::Response(e),
        }
    }
}

impl From<ConfigError> for Error {
    fn from(e: ConfigError) -> Self {
        Self::Config(e)
    }
}

impl From<EntropyError> for Error {
    fn from(e: EntropyError) -> Self {
        Self::Setup(e)
    }
}
impl From<InvalidControl> for Error {
    fn from(e: InvalidControl) -> Self {
        Self::Send(e.into())
    }
}
impl From<SendRefusal> for Error {
    fn from(e: SendRefusal) -> Self {
        match e {
            SendRefusal::CloseAlreadySent | SendRefusal::ConnectionFailed => Self::Closed,
            other => Self::Send(other),
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => f.debug_tuple("Io").field(&Shown::new(&**e)).finish(),
            Self::Send(e) => f.debug_tuple("Send").field(e).finish(),
            Self::Setup(e) => f.debug_tuple("Setup").field(e).finish(),
            Self::Protocol(e) => f.debug_tuple("Protocol").field(e).finish(),
            Self::Request(e) => f.debug_tuple("Request").field(e).finish(),
            Self::Response(e) => f.debug_tuple("Response").field(e).finish(),
            Self::Config(e) => f.debug_tuple("Config").field(e).finish(),
            Self::Allocation(e) => f.debug_tuple("Allocation").field(e).finish(),
            Self::Refused(e) => f.debug_tuple("Refused").field(e).finish(),
            Self::Runtime => f.write_str("Runtime"),
            Self::Closed => f.write_str("Closed"),
        }
    }
}

/// Whether `e` says "not now" rather than "broken". That includes a recall, which an application
/// answers in the same way. A deferral has no time in it, and news of a loss is the driver's.
pub(crate) fn is_timeout(e: &io::Error) -> bool {
    use straumr_host::stream::AfterRead;
    match straumr_host::stream::after_read(e) {
        AfterRead::NotReady | AfterRead::Recalled => true,
        AfterRead::Interrupted | AfterRead::Deferred | AfterRead::NewsOfLoss | AfterRead::Final => {
            false
        }
    }
}

/// Whether the stream says that the peer gave the reason, as a `TlsStream` does of an alert. That
/// explains a failed write, and is told in its place.
/// It is asked without naming its type, since anybody may bring one, whatever features this
/// crate has. The payload itself has to say so. A cause below it can be about another connection.
pub(crate) fn peer_explained(e: &io::Error) -> bool {
    e.get_ref()
        .is_some_and(|payload| straumr_base::SaidByPeer::marks(payload))
}

pub(crate) fn explanation(error: Error) -> Option<Error> {
    if let Error::Io(e) = &error
        && peer_explained(e)
    {
        Some(error)
    } else {
        straumr_base::panics::discard(error);
        None
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => f.write_str(e.operation.failure()),
            Self::Send(_) => f.write_str("the WebSocket refused the call"),
            Self::Setup(_) => f.write_str("could not obtain randomness for WebSocket setup"),
            Self::Protocol(_) => f.write_str("the WebSocket connection failed"),
            Self::Request(_) => f.write_str("the opening request was refused"),
            Self::Response(e) => f.write_str(e.summary()),
            Self::Config(_) => f.write_str("the handshake cannot be sent as configured"),
            Self::Allocation(_) => f.write_str("could not buffer the opening request"),
            Self::Refused(r) => core::fmt::Display::fmt(r, f),
            Self::Runtime => f.write_str("a Tokio runtime with timers is required"),
            Self::Closed => f.write_str("the connection is closed"),
        }
    }
}

impl std::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(&**e),
            Self::Protocol(e) => Some(e),
            Self::Setup(e) => Some(e),
            Self::Send(e) => Some(e),
            Self::Request(e) => Some(e),
            Self::Response(e) => Some(e),
            Self::Config(e) => Some(e),
            Self::Allocation(e) => Some(e),
            Self::Runtime | Self::Closed | Self::Refused(_) => None,
        }
    }
}
impl straumr_base::QuotesNobody for Error {}

#[cfg(test)]
mod tests {
    use std::string::ToString;

    use super::*;
    use crate::engine::MessageKind;
    use crate::opening::client::ClientHandshake;

    #[test]
    fn a_refused_send_is_no_failure_of_the_connection() {
        assert!(matches!(Error::from(SendRefusal::Busy), Error::Send(_)));
        assert!(matches!(
            Error::from(InvalidControl::ReasonTooLong),
            Error::Send(SendRefusal::Invalid(InvalidControl::ReasonTooLong))
        ));
    }

    #[test]
    fn what_a_stream_quotes_is_in_no_debug() {
        let error = Error::from(io::Error::new(io::ErrorKind::BrokenPipe, "hunter2"));
        assert_eq!(
            std::format!("{error:?}"),
            "Io(Custom { kind: BrokenPipe, .. })"
        );
        let error = Error::from(io::Error::from(io::ErrorKind::BrokenPipe));
        assert_eq!(std::format!("{error:?}"), "Io(Kind(BrokenPipe))");
    }

    /// What a message leaves out is its source, and whoever prints both reads
    /// nothing twice.
    #[test]
    fn a_message_does_not_repeat_its_source() {
        let too_large = ClientHandshake::with_nonce([0; 16])
            .verify_head(&vec![b'a'; ClientHandshake::DEFAULT_MAX_RESPONSE_HEAD + 1])
            .unwrap_err();
        assert!(matches!(too_large, ResponseRejected::HeadTooLarge(_)));
        for error in [
            Error::from(io::Error::from(io::ErrorKind::BrokenPipe)),
            Error::from(WsError::InvalidUtf8),
            Error::from(SendRefusal::Busy),
            Error::Setup(EntropyError::Unavailable),
            Error::Response(ResponseRejected::AllocationFailed),
            Error::from(RequestRefusal::NotGet),
            Error::from(ResponseRejected::AcceptMismatch),
            Error::from(too_large),
            Error::from(ConfigError::InvalidHost),
        ] {
            let source = std::error::Error::source(&error).unwrap().to_string();
            assert!(!error.to_string().contains(&source), "{error} / {source}");
        }
    }

    #[test]
    fn driver_preserves_fragment_refusal() {
        let reason = SendRefusal::FragmentInProgress {
            kind: MessageKind::Text,
        };
        assert!(matches!(
            Error::from(reason),
            Error::Send(actual) if actual == reason
        ));
        for reason in [SendRefusal::CloseAlreadySent, SendRefusal::ConnectionFailed] {
            assert!(matches!(Error::from(reason), Error::Closed));
        }
    }

    #[test]
    fn test_errors_display_states_rule() {
        assert_eq!(
            SendRefusal::ConnectionFailed.to_string(),
            "the connection failed"
        );
        assert_eq!(
            InvalidControl::ReasonTooLong.to_string(),
            "close reason over 123 bytes"
        );
        assert!(
            Error::Refused(
                Refusal::new(straumr_http_core::status::NOT_FOUND, [].into_iter()).unwrap()
            )
            .to_string()
            .contains("404")
        );
        assert_eq!(RequestRefusal::UnsupportedVersion.status(), 426);
    }
}
