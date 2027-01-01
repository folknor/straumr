use super::*;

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
    /// The server sent a final HTTP response declining the upgrade.
    Refused(crate::Refusal),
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

/// The stream operation that reported a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoOperation {
    /// Reading frames or an opening head.
    Read,
    /// Writing bytes.
    Write,
    /// Flushing accepted bytes.
    Flush,
    /// Ending the output side.
    Shutdown,
    /// Opening deadline or setup outside a stream call.
    Opening,
    /// No stream call is known, for example a driver panic.
    Other,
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

/// A shared transport failure. Dereferencing borrows the original I/O error.
#[derive(Clone)]
pub struct IoFailure {
    /// Which operation failed.
    pub operation: IoOperation,
    /// The original error including any TLS or transport payload.
    pub source: Arc<io::Error>,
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
impl IoFailure {
    /// Share a permanent I/O failure with all observers of the connection.
    #[must_use]
    pub fn new(operation: IoOperation, e: io::Error) -> Self {
        // budget: fixed: share one cause across all observers
        Self {
            operation,
            source: Arc::new(e),
            interruption: None,
        }
    }
}
impl Error {
    pub(crate) fn transport(operation: IoOperation, e: io::Error) -> Self {
        Self::Io(IoFailure::new(operation, e))
    }
    pub(crate) fn interrupted(
        operation: IoOperation,
        crate::driver::HandBack(e, cause): crate::driver::HandBack,
        resume: Resume,
    ) -> Self {
        let mut failure = IoFailure::new(operation, e);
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
        // budget: fixed: one error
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
impl From<crate::InvalidControl> for Error {
    fn from(e: crate::InvalidControl) -> Self {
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
