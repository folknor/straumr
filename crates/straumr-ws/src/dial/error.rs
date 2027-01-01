use super::*;
/// Failure of one dial, correlated with connector and WebSocket events.
#[derive(Debug)]
pub struct DialFailure {
    /// Absent when the runtime or destination failed validation before context creation.
    pub connection: Option<straumr_base::ids::ConnectionId>,
    /// The operation that failed and its original error.
    pub reason: DialError,
}
impl fmt::Display for DialFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.connection {
            Some(id) => write!(f, "WebSocket dial {} failed", id.get()),
            None => f.write_str("WebSocket dial failed before connection setup"),
        }
    }
}
impl std::error::Error for DialFailure
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.reason)
    }
}
impl straumr_base::QuotesNobody for DialFailure {}
/// A stream failure while waiting for the WebSocket upgrade.
pub struct UpgradeIo {
    peer: Option<TlsPeer>,
    error: straumr_base::panics::Contained<io::Error>,
}
impl UpgradeIo {
    pub(super) fn from_stream(peer: Option<TlsPeer>, error: io::Error) -> Self {
        Self {
            peer,
            error: straumr_base::panics::Contained::new(error),
        }
    }
    /// The TLS failure and the peer of the stream that reported it.
    pub fn tls(&self) -> Option<(TlsPeer, &TlsError)> {
        Some((
            self.peer?,
            straumr_tls::StreamFailure::of(&self.error).tls()?,
        ))
    }
    /// Whether the stream ended before the upgrade completed.
    pub fn truncated(&self) -> bool {
        self.error.kind() == io::ErrorKind::UnexpectedEof
            || matches!(
                straumr_tls::StreamFailure::of(&self.error),
                straumr_tls::StreamFailure::Truncated(_)
            )
    }
}
impl fmt::Debug for UpgradeIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        straumr_base::Shown::new(&*self.error).fmt(f)
    }
}
impl fmt::Display for UpgradeIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.truncated() {
            "the stream ended during the upgrade"
        } else {
            "the upgrade stream failed"
        })
    }
}
impl std::error::Error for UpgradeIo
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.error)
    }
}
impl straumr_base::QuotesNobody for UpgradeIo {}

/// By what happened, which has the same name through a proxy. The stage only says
/// where a timeout was.
impl From<ConnectError> for DialError {
    fn from(error: ConnectError) -> Self {
        use straumr_dial::ErrorKind as K;
        match error.kind() {
            K::ConnectTimeout => Self::ConnectorTimeout(error),
            K::TlsSetup => Self::TlsSetup(error),
            K::OriginCertificate => Self::Certificate(error),
            K::OriginTls => Self::Tls(error),
            K::Connect | K::Local(_) => Self::Connect(error),
            K::Invalid
            | K::Proxy
            | K::ProxyCertificate
            | K::ProxyTls
            | K::ProxyAuthenticationRequired
            | K::ProxyAuthenticationRejected
            | K::ProxyDigestRenewalExhausted
            | K::ProxyRefused(_)
            | K::Socks => Self::Connector(error),
        }
    }
}

/// A server checks our side of a TLS 1.3 handshake only after we are done with it.
/// So what it says then is a failure of TLS too, unlike an end of the stream.
pub(super) fn upgrade_error(
    peer: Option<TlsPeer>,
    error: crate::driver::opening::AnswerError,
) -> DialError {
    use crate::driver::opening::AnswerError;
    match error {
        AnswerError::Io(operation, e)
        | AnswerError::Stopped(operation, crate::driver::HandBack(e, _)) => {
            use straumr_dial::straumr_tls::StreamFailure;
            let failure = StreamFailure::of(&e);
            if let Some(owner) = peer
                && (matches!(failure, StreamFailure::Tls(_))
                    || straumr_dial::TlsFault::local_during_exchange(&failure))
            {
                return ConnectError::from_tls(owner, e).into();
            }
            DialError::Io(operation, UpgradeIo::from_stream(peer, e))
        }
        AnswerError::Refused(r) => DialError::Refused(r),
        AnswerError::Response(e) => DialError::Response(e),
        AnswerError::Expired => DialError::UpgradeTimeout,
    }
}

/// The operation that timed out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The connector step that ran out of time.
    Transport(ConnectorStage),
    /// The WebSocket request and its response.
    Upgrade,
}

/// Why no connection was opened. No message quotes the URL or a header.
///
/// # Examples
///
/// ```
/// use straumr_ws::{ClientHandshake, DialError, Dialer, UrlError, blocking};
///
/// match blocking::dial("http://a.example/", &ClientHandshake::template(), &Dialer::new()).map_err(|e|e.reason) {
///     Err(DialError::Url(e)) => assert_eq!(e, UrlError::InvalidScheme),
///     Err(DialError::Refused(r)) if r.status() == 401 => println!("log in again"),
///     Err(DialError::Certificate(_)) => println!("not trusted"),
///     Err(e) if e.timeout_stage().is_some() => println!("too slow"),
///     other => println!("{other:?}"),
/// }
/// ```
///
/// `Debug` quotes no foreign error, see [`crate::Error`].
#[non_exhaustive]
pub enum DialError {
    /// The configured clock depends on an executor.
    BlockingClock,
    /// A Tokio dial requires a current runtime.
    Runtime,
    /// The URL cannot be used. Nothing was dialled.
    Url(UrlError),
    /// The request cannot be sent. Nothing was dialled.
    Config(ConfigError),
    /// The opening request could not be buffered.
    Allocation(crate::memory::AllocationFailed),
    /// The WebSocket connection could not be initialized.
    ConnectionSetup(straumr_base::entropy::EntropyError),
    /// The name lookup or the connection failed, that of a proxy included. The kind
    /// of the error is `Local` if it failed on this host.
    Connect(ConnectError),
    /// The server certificate could not be authenticated.
    Certificate(ConnectError),
    /// TLS with the server failed for another reason. It can have refused the
    /// certificate of this client, which it may say only after the handshake.
    Tls(ConnectError),
    /// The TLS policy for the server or a proxy cannot be used, for example
    /// because its root source is unusable. A resource shortage reading
    /// that source is [`Self::Connect`] with a local error.
    TlsSetup(ConnectError),
    /// The connector failed, in its own words. `ProxyConnector::on_failure`
    /// hears more than fits here.
    Connector(ConnectError),
    /// The server answered with something other than `101`. Redirects are not
    /// followed.
    Refused(Refusal),
    /// The server's answer is not HTTP/1.1, or a `101` that breaks the rules, or its head is larger than
    /// [`crate::ClientHandshake::max_response_head`] or has too many fields.
    Response(ResponseRejected),
    /// The stream broke during the upgrade, or ended.
    Io(crate::transport::IoOperation, UpgradeIo),
    /// The deadline passed during the HTTP upgrade.
    UpgradeTimeout,
    /// The connector timed out before handing over the stream.
    ConnectorTimeout(ConnectError),
}

impl DialError {
    /// The stage supplied by the connector or the subsequent WebSocket upgrade.
    #[must_use]
    pub fn timeout_stage(&self) -> Option<Stage> {
        match self {
            Self::UpgradeTimeout => Some(Stage::Upgrade),
            Self::ConnectorTimeout(error) => Some(Stage::Transport(error.stage())),
            _ => None,
        }
    }

    /// Whether a proxy did not take the login, also if the time ran out as it said so. Do not
    /// send the same one again if so: that can lock the account.
    #[must_use]
    pub fn login_refusal(&self) -> Option<straumr_dial::LoginRefusal> {
        match self {
            Self::Connect(e)
            | Self::Certificate(e)
            | Self::Tls(e)
            | Self::TlsSetup(e)
            | Self::Connector(e)
            | Self::ConnectorTimeout(e) => e.login_refusal(),
            _ => None,
        }
    }

    /// The TLS error behind this one, and whether it is of the TLS with the
    /// server or with a proxy, if that is known.
    #[must_use]
    pub fn tls(&self) -> Option<(TlsPeer, &TlsError)> {
        match self {
            Self::Connect(e)
            | Self::Certificate(e)
            | Self::Tls(e)
            | Self::TlsSetup(e)
            | Self::Connector(e)
            | Self::ConnectorTimeout(e) => e.tls(),
            Self::Io(_, e) => e.tls(),
            _ => None,
        }
    }
}

impl fmt::Debug for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, field): (_, &dyn fmt::Debug) = match self {
            Self::BlockingClock => return f.write_str("BlockingClock"),
            Self::Runtime => return f.write_str("Runtime"),
            Self::Url(e) => ("Url", e),
            Self::Config(e) => ("Config", e),
            Self::Allocation(e) => ("Allocation", e),
            Self::ConnectionSetup(e) => ("ConnectionSetup", e),
            Self::Connect(e) => ("Connect", e),
            Self::Certificate(e) => ("Certificate", e),
            Self::Tls(e) => ("Tls", e),
            Self::TlsSetup(e) => ("TlsSetup", e),
            Self::Connector(e) => ("Connector", e),
            Self::Refused(e) => ("Refused", e),
            Self::Response(e) => ("Response", e),
            Self::Io(_, e) => ("Io", e),
            Self::UpgradeTimeout => return f.write_str("UpgradeTimeout"),
            Self::ConnectorTimeout(error) => ("ConnectorTimeout", error),
        };
        f.debug_tuple(name).field(field).finish()
    }
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlockingClock => f.write_str("a blocking dial needs an independent clock"),
            Self::Runtime => f.write_str("a Tokio runtime with timers is required"),
            Self::Url(_) => f.write_str("the URL cannot be used"),
            Self::Config(_) => f.write_str("the request cannot be sent"),
            Self::Allocation(_) => f.write_str("could not buffer the opening request"),
            Self::ConnectionSetup(_) => f.write_str("the WebSocket could not be set up"),
            Self::Connect(e) if matches!(e.kind(), straumr_dial::ErrorKind::Local(_)) => {
                f.write_str("the connection failed on this host")
            }
            Self::Connect(_) => f.write_str("the server could not be reached"),
            Self::Certificate(_) => f.write_str("the server is not trusted"),
            Self::Tls(_) => f.write_str("TLS with the server failed"),
            Self::TlsSetup(_) => f.write_str("no TLS session could be prepared"),
            Self::Connector(_) => f.write_str("the connector failed"),
            Self::Refused(r) => core::fmt::Display::fmt(r, f),
            Self::Response(e) => f.write_str(e.summary()),
            Self::Io(operation, _) => f.write_str(operation.failure()),
            Self::UpgradeTimeout => f.write_str("timed out waiting for the upgrade"),
            Self::ConnectorTimeout(error) => f.write_str(match error.stage() {
                ConnectorStage::Resolve => "timed out looking up the host",
                ConnectorStage::Dial => "timed out connecting",
                ConnectorStage::Tls => "timed out setting up TLS",

                ConnectorStage::Connector => "timed out in the connector",
            }),
        }
    }
}

impl std::error::Error for DialError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Url(e) => Some(e),
            Self::Config(e) => Some(e),
            Self::Allocation(e) => Some(e),
            Self::Response(e) => Some(e),
            Self::Connect(e)
            | Self::Tls(e)
            | Self::TlsSetup(e)
            | Self::Certificate(e)
            | Self::Connector(e) => Some(e),
            Self::ConnectionSetup(e) => Some(e),
            Self::Io(_, e) => Some(e),
            Self::BlockingClock | Self::Runtime | Self::UpgradeTimeout => None,
            Self::ConnectorTimeout(error) => Some(error),
            Self::Refused(_) => None,
        }
    }
}
impl straumr_base::QuotesNobody for DialError {}
