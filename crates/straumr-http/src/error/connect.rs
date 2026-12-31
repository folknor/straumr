//! The connector has no request record, pool, reader or total deadline.
use super::*;
use crate::{
    TlsSetupError,
    socket::{DialWait, InvalidAddress},
};

/// Only the client has a pool. Its waits cannot be reported by a connector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorStage {
    Resolve,
    Dial,
    Tls,
    Connector,
}
impl From<ConnectorStage> for ConnectStage {
    fn from(stage: ConnectorStage) -> Self {
        match stage {
            ConnectorStage::Resolve => Self::Resolve,
            ConnectorStage::Dial => Self::Dial,
            ConnectorStage::Tls => Self::Tls,
            ConnectorStage::Connector => Self::Connector,
        }
    }
}
impl fmt::Display for ConnectorStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&ConnectStage::from(*self), f)
    }
}
pub type ConnectResult<T> = std::result::Result<T, ConnectError>;

/// Whose time was spent. Only the connector's own limit applies to other callers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConnectLimit {
    Connector,
    Deadline(Deadline),
    /// A share of the caller's remaining time.
    Share,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialKind {
    Local,
    Invalid(InvalidAddress),
    NoRoute,
    Unreachable,
    UnknownName,
    Silent,
    Retired,
}
/// Details retained even when a proxy has its own error as the source.
#[derive(Debug, Clone, Copy)]
pub struct DialFailure {
    kind: DialKind,
    io_kind: io::ErrorKind,
    diagnostic: HttpFailure,
}
impl DialFailure {
    pub fn kind(&self) -> DialKind {
        self.kind
    }
    pub fn io_kind(&self) -> io::ErrorKind {
        self.io_kind
    }
    pub fn diagnostic(&self) -> HttpFailure {
        self.diagnostic
    }
}

/// The failures of a connector, including a proxy forwarding a request.
pub enum ConnectReason {
    InvalidRoute,
    UnsupportedScheme,
    InvalidSettings,
    Dial(DialFailure),
    Setup(Arc<TlsSetupError>),
    Tls(TlsFailure),
    Timeout {
        limit: ConnectLimit,
        waiting: Option<DialWait>,
    },
    Random,
    Socket,
    Invariant,
    Capacity,
    LoginProvider,
    Proxy,
    AuthenticationRequired,
    AuthenticationRejected,
    DigestRenewalExhausted,
    Refused(StatusCode),
    Socks(SocksReply),
    /// Another failure opening a connection.
    Other,
}
impl ConnectReason {
    pub fn dial(error: &DialError, limit: ConnectLimit) -> Self {
        let kind = match error {
            DialError::Local(_) => DialKind::Local,
            DialError::NoRoute(_) => DialKind::NoRoute,
            DialError::Unreachable(_) => DialKind::Unreachable,
            DialError::UnknownName(_) => DialKind::UnknownName,
            DialError::Silent(_) => DialKind::Silent,
            DialError::Retired => DialKind::Retired,
            DialError::Invalid(e) => DialKind::Invalid(*e),
            DialError::Expired(wait) => {
                return Self::Timeout {
                    limit,
                    waiting: Some(*wait),
                };
            }
        };
        Self::Dial(DialFailure {
            kind,
            io_kind: error.io_kind(),
            diagnostic: error.diagnostic(),
        })
    }
    pub fn kind(&self) -> ErrorKind {
        use ErrorKind as K;
        match self {
            // The answer of a resolver is over a limit of this host, and nobody set it.
            Self::Dial(DialFailure {
                kind: DialKind::Invalid(InvalidAddress::TooMany),
                ..
            }) => K::Local(LocalKind::Socket),
            Self::InvalidRoute
            | Self::InvalidSettings
            | Self::UnsupportedScheme
            | Self::Dial(DialFailure {
                kind: DialKind::Invalid(_),
                ..
            }) => K::Invalid,
            Self::Dial(DialFailure {
                kind: DialKind::Local,
                ..
            })
            | Self::Socket => K::Local(LocalKind::Socket),
            Self::Dial(_) | Self::Other => K::Connect,
            Self::Setup(_) => K::TlsSetup,
            Self::Tls(tls) => tls.kind,
            Self::Timeout { .. } => K::ConnectTimeout,
            Self::Random => K::Local(LocalKind::Random),
            Self::Invariant => K::Local(LocalKind::Invariant),
            Self::Capacity => K::Local(LocalKind::ProxyCapacity),
            Self::LoginProvider => K::Local(LocalKind::LoginProvider),
            Self::Proxy => K::Proxy,
            Self::AuthenticationRequired => K::ProxyAuthenticationRequired,
            Self::AuthenticationRejected => K::ProxyAuthenticationRejected,
            Self::DigestRenewalExhausted => K::ProxyDigestRenewalExhausted,
            Self::Refused(s) => K::ProxyRefused(*s),
            Self::Socks(s) => K::Socks(*s),
        }
    }
}
/// No call evidence can cross this boundary, even from an application connector.
#[derive(Clone)]
pub struct ConnectError {
    reason: Held<ConnectReason>,
    stage: ConnectorStage,
    source: Option<Cause>,
    detail: Option<Held<Known>>,
}
impl ConnectError {
    pub fn new(reason: ConnectReason) -> Self {
        Self {
            stage: ConnectorStage::Connector,
            reason: Contained::new(Arc::new(reason)),
            source: None,
            detail: None,
        }
    }
    pub fn reason(&self) -> &ConnectReason {
        &self.reason
    }
    pub fn kind(&self) -> ErrorKind {
        self.reason().kind()
    }
    pub fn at_stage(mut self, stage: ConnectorStage) -> Self {
        self.stage = stage;
        self
    }
    pub fn stage(&self) -> ConnectorStage {
        self.stage
    }
    pub fn timeout(stage: ConnectorStage, limit: ConnectLimit) -> Self {
        Self::new(ConnectReason::Timeout {
            limit,
            waiting: None,
        })
        .at_stage(stage)
    }
    pub fn setup(error: TlsSetupError) -> Self {
        Self::new(ConnectReason::Setup(Arc::new(error))).at_stage(ConnectorStage::Tls)
    }
    pub fn from_tls(peer: TlsPeer, error: io::Error) -> Self {
        Self::new(ConnectReason::Tls(TlsFailure::new(peer, &error))).with_source(error)
    }
    pub fn from_dial(stage: ConnectorStage, error: DialError, end: Deadline) -> Self {
        let reason = ConnectReason::dial(&error, ConnectLimit::Deadline(end));
        Self::new(reason).at_stage(stage).with_source(error)
    }
    /// The time ran out for a dial that a failure of this host had spoiled before. Another
    /// address was still open, so this is a timeout and no answer to whoever waits for the same
    /// dial with time left. The diagnostics hear of the failure.
    pub(crate) fn spoiled_dial(stage: ConnectorStage, error: DialError, end: Deadline) -> Self {
        let mut late = Self::new(ConnectReason::Timeout {
            limit: ConnectLimit::Deadline(end),
            waiting: Some(DialWait::Local),
        });
        let told = Known::Told(error.diagnostic());
        late.detail = Some(Contained::new(Arc::new(told)));
        late.at_stage(stage).with_source(error)
    }
    pub fn with_source(mut self, error: impl StdError + Send + Sync + 'static) -> Self {
        self.source = Some(Cause {
            error: Contained::new(Arc::new(error)),
            plain: false,
        });
        self
    }
    /// The connector vouches that Debug quotes no foreign text.
    pub fn with_plain_source(self, error: impl StdError + Send + Sync + 'static) -> Self {
        let mut e = self.with_source(error);
        if let Some(source) = &mut e.source {
            source.plain = true;
        }
        e
    }
    /// TLS of a PAC server can be behind a proxy failure.
    pub fn pac_tls(mut self, error: tls::Error) -> Self {
        self.detail = Some(Contained::new(Arc::new(Known::Tls(
            TlsPeer::PacServer,
            error,
        ))));
        self
    }
    pub fn tls(&self) -> Option<(TlsPeer, &tls::Error)> {
        let known = match self.reason() {
            ConnectReason::Tls(t) => &**t.detail,
            _ => &***self.detail.as_ref()?,
        };
        if let Known::Tls(peer, e) = known {
            Some((*peer, e))
        } else {
            None
        }
    }
    pub fn diagnostic(&self) -> HttpFailure {
        Error::from(self.clone()).diagnostic()
    }
}
impl fmt::Debug for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Error::from(self.clone()).fmt(f)
    }
}
impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, {}", self.kind(), self.stage)
    }
}
impl StdError for ConnectError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        if let Some(c) = &self.source {
            return Some(c.error());
        }
        if let ConnectReason::Setup(e) = self.reason() {
            return Some(&**e);
        }
        None
    }
}
impl From<ConnectError> for Error {
    fn from(e: ConnectError) -> Self {
        let stage = e.stage.into();
        Self::from_connector(e, Some(stage))
    }
}
impl Error {
    pub(super) fn from_connector(e: ConnectError, stage: Option<ConnectStage>) -> Self {
        let mut error = Error::new(Reason::Connector(e.reason.clone()));
        error.connect_stage = stage;
        error.known = match e.reason() {
            ConnectReason::Tls(t) => Some(t.detail.clone()),
            _ => e.detail.clone(),
        };
        error.source = e.source.or_else(|| match &**e.reason {
            ConnectReason::Setup(t) => Some(Cause {
                error: Contained::new(Arc::<TlsSetupError>::clone(t)),
                plain: false,
            }),
            _ => None,
        });
        error
    }
}
