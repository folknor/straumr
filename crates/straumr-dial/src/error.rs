use crate::model::ConnectFailure;
use crate::{StatusCode, socket::DialError, tls::TlsPeer};
use std::{error::Error as StdError, fmt, io, sync::Arc};
use straumr_base::time::Deadline;
use straumr_base::{Shown, panics::Contained};
use straumr_tls::model::TlsCause;
use straumr_tls::tls;

use crate::{
    TlsSetupError,
    socket::{DialWait, InvalidAddress},
};
/// What failed on this host, whatever the peer and the network did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalKind {
    /// No worker was free for TLS or the driver could not get its result.
    TlsWorker(straumr_tls::TlsWorkerFault),
    /// This host could not prepare or run TLS.
    Tls,
    /// The system gave no random numbers outside TLS.
    Random,
    /// A socket or a name lookup, as the [`DialError`] has it that is the source, or that of the
    /// proxy's error.
    Socket,
    /// Something that cannot happen did. A bug in the connector, which no waiting repairs.
    Invariant,
    /// A connector for proxies has used up what it has: places for logins or for lookups of a
    /// route, or the count of a Digest nonce. Neither the proxy nor its settings are at fault.
    ProxyCapacity,
    /// This host could not do its part of looking up a route. It got no thread for that or lost
    /// one before it had a result, or was out of something that it needed to read the settings or
    /// to fetch and run a PAC script, or the engine for scripts failed by itself. Nothing says that
    /// the proxy or its settings are at fault.
    ProxyLookup,
    /// What makes the logins for a proxy failed by itself. The proxy has refused nothing.
    LoginProvider,
}
/// What happened to a connection, by whose failure it was. No request had begun on it, but that
/// alone does not make a dial worth another try. A client maps every kind to its own, so that one
/// that is added here has to be decided about there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// This host failed.
    Local(LocalKind),
    /// The route or the settings cannot be used, or the connector gave a stream that does not
    /// fit the [`Target`](crate::Target).
    Invalid,
    /// The lookup or the dial failed, and it is not known that a socket or a lookup of this
    /// host's was at fault.
    Connect,
    /// The TLS policy for the origin or the proxy gave no session. It is built before each dial,
    /// so this one was not made.
    TlsSetup,
    /// The certificate of the origin was refused here. [`ConnectError::tls`] has the reason.
    OriginCertificate,
    /// TLS with the origin failed otherwise.
    OriginTls,
    /// The certificate of an `https` proxy was refused here.
    ProxyCertificate,
    /// TLS with the proxy failed otherwise.
    ProxyTls,
    /// The proxy failed in another way than those here.
    Proxy,
    /// The proxy asks for a login, and there is none for it.
    ProxyAuthenticationRequired,
    /// The login for the proxy was refused: by the proxy, by whoever makes the login, or here,
    /// because one of them had refused it earlier. The source says which of the three.
    ProxyAuthenticationRejected,
    /// A renewed proxy Digest nonce was also stale. The password may still work.
    ProxyDigestRenewalExhausted,
    /// The proxy answered `CONNECT` with this status.
    ProxyRefused(StatusCode),
    /// The SOCKS proxy refused the connection. Its reply is in the source.
    Socks,
    /// No connection was ready in time.
    ConnectTimeout,
}
/// That a proxy got no login that it takes. The same password does no better the next time, and
/// sent again and again it can lock the account. So ask for this before any retry, also after a
/// timeout, and give the error to whoever has the password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginRefusal {
    /// The proxy asks for a login, and there is none for it.
    Required,
    /// The login was refused: by the proxy, by whoever makes the login, or here, because one of
    /// them had refused it earlier.
    Rejected,
}
impl ErrorKind {
    /// Whether it is about a login that the proxy does not take.
    pub fn login_refusal(self) -> Option<LoginRefusal> {
        match self {
            Self::ProxyAuthenticationRequired => Some(LoginRefusal::Required),
            Self::ProxyAuthenticationRejected => Some(LoginRefusal::Rejected),
            Self::Local(_)
            | Self::Invalid
            | Self::Connect
            | Self::TlsSetup
            | Self::OriginCertificate
            | Self::OriginTls
            | Self::ProxyCertificate
            | Self::ProxyTls
            | Self::Proxy
            | Self::ProxyDigestRenewalExhausted
            | Self::ProxyRefused(_)
            | Self::Socks
            | Self::ConnectTimeout => None,
        }
    }
}
impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "the route or connection settings cannot be used",
            Self::Local(LocalKind::TlsWorker(why)) => return why.fmt(f),
            Self::Local(LocalKind::Tls) => "this host could not run TLS",
            Self::Local(LocalKind::Random) => "the system gave no random numbers",
            Self::Local(LocalKind::Socket) => "this host could not set up a connection",
            Self::Local(LocalKind::LoginProvider) => "what makes the logins for the proxy failed",
            Self::Local(LocalKind::ProxyCapacity) => {
                "the connector for proxies has used up its capacity"
            }
            Self::Local(LocalKind::ProxyLookup) => "this host could not look up the proxy",
            Self::Local(LocalKind::Invariant) => "the connector broke an invariant of its own",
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
            Self::Socks => "the SOCKS proxy refused the connection",
            Self::ConnectTimeout => "no connection was ready within the connect timeout",
        })
    }
}
fn tls_event(peer: TlsPeer, cause: TlsCause) -> ConnectFailure {
    match peer {
        TlsPeer::Origin => ConnectFailure::OriginTls(cause),
        TlsPeer::Proxy => ConnectFailure::ProxyTls(cause),
        TlsPeer::PacServer => ConnectFailure::PacTls(cause),
    }
}
/// What failed on a TLS stream, before naming the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsFault {
    /// The socket failed or the stream ended without an authenticated close.
    Transport,
    /// The certificate of the peer was refused.
    Certificate,
    /// This host could not supply a worker or its result.
    Worker(straumr_tls::TlsWorkerFault),
    /// This side could not run TLS.
    Local,
    /// Any other handshake or record failure, including an unmarked error.
    Handshake,
}

impl TlsFault {
    /// Pass only errors from the stream itself. A bare I/O kind says nothing
    /// about the transport under TLS.
    pub fn of(error: &io::Error) -> Self {
        Self::classify(&straumr_tls::StreamFailure::of(error))
    }

    /// For a driver that has not shut down its established stream. A closed
    /// write side can then be the mandatory reply to a TLS 1.2 peer's
    /// close_notify. It does not establish a failure of this host.
    pub fn local_during_exchange(failure: &straumr_tls::StreamFailure<'_>) -> bool {
        failure.local() && !matches!(failure, straumr_tls::StreamFailure::Closed)
    }

    fn classify(failure: &straumr_tls::StreamFailure<'_>) -> Self {
        if failure.transport_loss() {
            return Self::Transport;
        }
        if let Some(e) = failure.tls() {
            if e.certificate().is_some() {
                return Self::Certificate;
            }
            if let Some(why) = straumr_tls::TlsWorkerFault::of(e) {
                return Self::Worker(why);
            }
        }
        if failure.local() {
            Self::Local
        } else {
            Self::Handshake
        }
    }
}

/// The classification of a failure reported by a particular TLS stream.
pub struct TlsFailure {
    kind: ErrorKind,
    detail: Held<Known>,
}

impl TlsFailure {
    /// Capture both classification and diagnostic before wrapping the stream error.
    pub fn new(peer: TlsPeer, error: &io::Error) -> Self {
        let failure = straumr_tls::StreamFailure::of(error);
        let kind = match (peer, TlsFault::classify(&failure)) {
            (_, TlsFault::Local) => ErrorKind::Local(LocalKind::Tls),
            (_, TlsFault::Worker(why)) => ErrorKind::Local(LocalKind::TlsWorker(why)),
            (TlsPeer::Origin, TlsFault::Certificate) => ErrorKind::OriginCertificate,
            (TlsPeer::Proxy, TlsFault::Certificate) => ErrorKind::ProxyCertificate,
            (TlsPeer::Origin, TlsFault::Transport | TlsFault::Handshake) => ErrorKind::OriginTls,
            (TlsPeer::Proxy, TlsFault::Transport | TlsFault::Handshake) => ErrorKind::ProxyTls,
            // To find a proxy is a part of using one.
            (TlsPeer::PacServer, _) => ErrorKind::Proxy,
        };
        let detail = match failure.tls() {
            Some(error) => Known::Tls(peer, error.clone()),
            None => Known::Told(tls_event(peer, straumr_tls::failure_cause(error))),
        };
        Self {
            kind,
            detail: Contained::new(Arc::new(detail)),
        }
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
    pub fn tls(&self) -> Option<(TlsPeer, &tls::Error)> {
        self.detail.tls()
    }
    pub fn diagnostic(&self) -> ConnectFailure {
        self.detail.diagnostic()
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
type Held<T> = Contained<Arc<T>>;

#[derive(Clone)]
struct Cause {
    error: Held<dyn StdError + Send + Sync>,
}
impl Cause {
    fn error(&self) -> &(dyn StdError + Send + Sync + 'static) {
        &**self.error
    }
}

/// What is known of the cause beside its type.
enum Known {
    /// Identified by the owner of the TLS stream.
    Tls(TlsPeer, tls::Error),
    /// A diagnostic reported by the connector.
    Told(ConnectFailure),
}

impl Known {
    fn tls(&self) -> Option<(TlsPeer, &tls::Error)> {
        match self {
            Self::Tls(peer, e) => Some((*peer, e)),
            Self::Told(_) => None,
        }
    }
    fn diagnostic(&self) -> ConnectFailure {
        match self {
            Self::Tls(peer, e) => tls_event(*peer, TlsCause::Tls(e.diagnostic())),
            Self::Told(f) => *f,
        }
    }
}
/// Where a connector was. A client can also wait for a place in its pool, which no connector reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorStage {
    Resolve,
    Dial,
    Tls,
    Connector,
}
impl std::fmt::Display for ConnectorStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Resolve => "looking up the host",
            Self::Dial => "connecting",
            Self::Tls => "setting up TLS",
            Self::Connector => "in the connector",
        })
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
    diagnostic: ConnectFailure,
}
impl DialFailure {
    /// Whose failure a dial was. One that was cut short by its deadline is a timeout and has
    /// what it was waiting for. Every variant is decided about here, so whoever matches the
    /// [`DialKind`] hears of a new one from the compiler.
    pub fn of(error: &DialError) -> Result<Self, DialWait> {
        let kind = match error {
            DialError::Local(_) => DialKind::Local,
            DialError::NoRoute(_) => DialKind::NoRoute,
            DialError::Unreachable(_) => DialKind::Unreachable,
            DialError::UnknownName(_) => DialKind::UnknownName,
            DialError::Silent(_) => DialKind::Silent,
            DialError::Retired => DialKind::Retired,
            DialError::Invalid(e) => DialKind::Invalid(*e),
            DialError::Expired(wait) => return Err(*wait),
        };
        Ok(Self {
            kind,
            io_kind: error.io_kind(),
            diagnostic: error.diagnostic(),
        })
    }
    pub fn kind(&self) -> DialKind {
        self.kind
    }
    pub fn io_kind(&self) -> io::ErrorKind {
        self.io_kind
    }
    pub fn diagnostic(&self) -> ConnectFailure {
        self.diagnostic
    }
}

/// The failures of a connector, including a proxy forwarding a request.
pub enum ConnectReason {
    InvalidRoute,
    UnsupportedScheme,
    InvalidSettings,
    Dial(DialFailure),
    Setup(TlsPeer, Arc<TlsSetupError>),
    Tls(TlsFailure),
    Timeout {
        limit: ConnectLimit,
        waiting: Option<DialWait>,
    },
    Random,
    Socket,
    Invariant,
    Capacity,
    /// This host could not do its part of looking up a route.
    ProxyLookup,
    LoginProvider,
    Proxy,
    AuthenticationRequired,
    AuthenticationRejected,
    DigestRenewalExhausted,
    Refused(StatusCode),
    Socks,
    /// Another failure opening a connection.
    Other,
}
impl ConnectReason {
    pub fn dial(error: &DialError, limit: ConnectLimit) -> Self {
        match DialFailure::of(error) {
            Ok(failure) => Self::Dial(failure),
            Err(wait) => Self::Timeout {
                limit,
                waiting: Some(wait),
            },
        }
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
            Self::Setup(_, error) => match error.fault() {
                crate::tls::TlsSetupFault::Policy => K::TlsSetup,
                crate::tls::TlsSetupFault::Local => K::Local(LocalKind::Tls),
                crate::tls::TlsSetupFault::Worker(why) => K::Local(LocalKind::TlsWorker(why)),
            },
            Self::Tls(tls) => tls.kind,
            Self::Timeout { .. } => K::ConnectTimeout,
            Self::Random => K::Local(LocalKind::Random),
            Self::Invariant => K::Local(LocalKind::Invariant),
            Self::Capacity => K::Local(LocalKind::ProxyCapacity),
            Self::ProxyLookup => K::Local(LocalKind::ProxyLookup),
            Self::LoginProvider => K::Local(LocalKind::LoginProvider),
            Self::Proxy => K::Proxy,
            Self::AuthenticationRequired => K::ProxyAuthenticationRequired,
            Self::AuthenticationRejected => K::ProxyAuthenticationRejected,
            Self::DigestRenewalExhausted => K::ProxyDigestRenewalExhausted,
            Self::Refused(s) => K::ProxyRefused(*s),
            Self::Socks => K::Socks,
        }
    }
}
/// Why a connector gave no connection, with the cause as the `source()`. It says nothing of a
/// request, and a client takes no such claim from it.
///
/// `Debug` prints the cause if it is known to quote nobody, and otherwise at most its
/// [`io::ErrorKind`].
#[derive(Clone)]
pub struct ConnectError {
    reason: Held<ConnectReason>,
    stage: ConnectorStage,
    source: Option<Cause>,
    detail: Option<Held<Known>>,
}
impl ConnectError {
    pub fn new(reason: ConnectReason) -> Self {
        let detail = match &reason {
            ConnectReason::Setup(peer, error) => match (error.tls(), error.fault()) {
                (Some(e), _) => Some(Known::Tls(*peer, e.clone())),
                (None, crate::tls::TlsSetupFault::Policy) => None,
                (None, fault) => Some(Known::Told(ConnectFailure::Local(Some(fault.io_kind())))),
            },
            _ => None,
        };
        Self {
            stage: ConnectorStage::Connector,
            reason: Contained::new(Arc::new(reason)),
            source: None,
            detail: detail.map(|known| Contained::new(Arc::new(known))),
        }
    }
    pub fn reason(&self) -> &ConnectReason {
        &self.reason
    }
    pub fn kind(&self) -> ErrorKind {
        self.reason().kind()
    }
    /// Whether the proxy did not take the login. A connector that was refused as the time ran
    /// out says this and not the timeout.
    pub fn login_refusal(&self) -> Option<LoginRefusal> {
        self.kind().login_refusal()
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
        Self::new(ConnectReason::Setup(TlsPeer::Origin, Arc::new(error)))
            .at_stage(ConnectorStage::Tls)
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
        });
        self
    }
    /// TLS of a PAC server can be behind a proxy failure.
    pub fn pac_tls(mut self, error: tls::Error) -> Self {
        self.detail = Some(Contained::new(Arc::new(Known::Tls(
            TlsPeer::PacServer,
            error,
        ))));
        self
    }
    fn known(&self) -> Option<&Known> {
        match self.reason() {
            ConnectReason::Tls(t) => Some(&t.detail),
            _ => Some(self.detail.as_ref()?),
        }
    }

    pub fn tls(&self) -> Option<(TlsPeer, &tls::Error)> {
        self.known()?.tls()
    }

    /// What was said of the cause beside the kind, where that is no TLS error. A client that
    /// makes an error of its own of this keeps it apart from what the kind alone says.
    #[doc(hidden)]
    pub fn told(&self) -> Option<ConnectFailure> {
        match self.known()? {
            Known::Told(told) => Some(*told),
            Known::Tls(..) => None,
        }
    }

    /// Keep the classification when attaching this failure to a higher-level error.
    #[doc(hidden)]
    pub fn into_reason(self) -> Contained<Arc<ConnectReason>> {
        self.reason
    }
    /// The guarded source.
    #[doc(hidden)]
    pub fn shared_source(&self) -> Option<Contained<Arc<dyn StdError + Send + Sync>>> {
        if let Some(c) = &self.source {
            return Some(c.error.clone());
        }
        if let ConnectReason::Setup(_, t) = self.reason() {
            let source: Arc<dyn StdError + Send + Sync> = Arc::<TlsSetupError>::clone(t);
            return Some(Contained::new(source));
        }
        None
    }
    pub fn diagnostic(&self) -> ConnectFailure {
        use ConnectFailure as F;
        if let Some(detail) = self.known() {
            return detail.diagnostic();
        }
        if let ConnectReason::Dial(d) = self.reason() {
            return d.diagnostic();
        }
        let io = self
            .source()
            .and_then(|s| s.downcast_ref::<io::Error>())
            .map(io::Error::kind);
        match self.kind() {
            ErrorKind::Invalid => F::Invalid,
            ErrorKind::Local(_) => F::Local(io),
            ErrorKind::Connect => F::Transport(io),
            ErrorKind::ConnectTimeout => F::Timeout,
            ErrorKind::TlsSetup => F::TlsSetup,
            ErrorKind::OriginCertificate | ErrorKind::OriginTls => F::OriginTls(TlsCause::Unknown),
            ErrorKind::ProxyCertificate | ErrorKind::ProxyTls => F::ProxyTls(TlsCause::Unknown),
            ErrorKind::Proxy
            | ErrorKind::ProxyAuthenticationRequired
            | ErrorKind::ProxyAuthenticationRejected
            | ErrorKind::ProxyDigestRenewalExhausted
            | ErrorKind::ProxyRefused(_)
            | ErrorKind::Socks => F::Proxy,
        }
    }
}
impl fmt::Debug for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = f.debug_struct("ConnectError");
        out.field("kind", &self.kind()).field("stage", &self.stage);
        if let Some(tls) = self.tls() {
            out.field("tls", &tls);
        }
        if let Some(error) = self.source() {
            out.field("source", &Shown::new(error));
        }
        out.finish_non_exhaustive()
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
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        if let Some(c) = &self.source {
            return Some(c.error());
        }
        if let ConnectReason::Setup(_, e) = self.reason() {
            return Some(&**e);
        }
        None
    }
}
impl straumr_base::QuotesNobody for ConnectError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use straumr_tls::tls;

    const MARKER: &str = "hunter2";

    #[test]
    fn socket_setup_shows_an_error_of_the_crates_above() {
        let cause = io::Error::other(crate::InvalidOrigin::Credentials);
        let error = straumr_host::failure::SocketOperation::Nonblocking
            .check::<()>(Err(cause))
            .unwrap_err();
        let text = format!("{:?}", Shown::new(&error));
        assert!(text.contains("Nonblocking"), "{text}");
        assert!(text.contains("Credentials"), "{text}");
    }

    #[test]
    fn only_what_is_vouched_for_is_shown() {
        let foreign = || io::Error::new(io::ErrorKind::TimedOut, MARKER);
        for error in [
            foreign(),
            io::Error::other(foreign()),
            io::Error::other(Arc::new(foreign())),
            crate::socket::DialError::Local(foreign()).into(),
            io::Error::other(crate::socket::DialError::Local(foreign())),
        ] {
            let shown = format!("{:?}", Shown::new(&error));
            assert!(!shown.contains(MARKER), "{shown}");
            assert!(shown.contains("TimedOut"), "{shown}");
        }
        // A socket that a timeout has ended has another kind, and still says so.
        for error in [foreign(), io::ErrorKind::TimedOut.into()] {
            let shown = format!("{:?}", Shown::new(&straumr_host::stream::over(error)));
            assert!(!shown.contains(MARKER), "{shown}");
            assert!(shown.contains("TimedOut"), "{shown}");
        }
        let known = io::Error::new(io::ErrorKind::InvalidData, tls::Error::BadRecordMac);
        assert!(format!("{:?}", Shown::new(&known)).contains("BadRecordMac"));
        use crate::tls::TlsSetupError::{PolicyBesideFactory, TlsDisabled, UnofferedProtocol};
        for (known, name) in [
            (io::Error::other(PolicyBesideFactory), "BesideFactory"),
            (io::Error::other(TlsDisabled), "TlsDisabled"),
            (io::Error::other(UnofferedProtocol), "UnofferedProtocol"),
        ] {
            let shown = format!("{:?}", Shown::new(&known));
            assert!(shown.contains(name), "{shown}");
        }
        let system = io::Error::from_raw_os_error(2);
        assert_eq!(
            format!("{:?}", Shown::new(&system)),
            format!("{system:?}"),
            "the system's own text"
        );
    }
}
