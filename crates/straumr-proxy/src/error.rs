use crate::{SocksReply, model::ProxyPacShortage as Shortage};
use std::{fmt, io, sync::Arc};
use straumr_dial::{TlsPeer, socket::DialError};
use straumr_host::failure::exhausted;
use straumr_http_core::{HttpRule, InvalidLimit, UsageError};

impl ScriptFailure {
    fn says(&self) -> Says {
        match self {
            Self::LoadTimeout => Says::Time,
            Self::Engine => Says::Host,
            Self::Worker(why) => why.says(),
            Self::Shortage(cause) => match cause {
                Shortage::NameCapacity => Says::Full,
                Shortage::NameThread | Shortage::NameLookup | Shortage::OwnAddress => Says::Host,
                Shortage::WorkLimit
                | Shortage::NameTimeout
                | Shortage::NamePending
                | Shortage::NameUnavailable => Says::Here,
            },
            Self::DiscoveryInputs | Self::Inconclusive | Self::BudgetSpent => Says::Here,
            Self::CacheCapacity => Says::Full,
            Self::TooLong
            | Self::Quarantined
            | Self::NoAnswer
            | Self::ExecutionLimit
            | Self::DoesNotLoad { .. }
            | Self::Threw { .. }
            | Self::NotText
            | Self::UnusableAnswer => Says::Source,
        }
    }
}

impl PacFailureCause {
    pub(crate) fn says(&self) -> Says {
        use crate::{PacFetchFailure as Fetch, WpadFailure as Discovery};
        match self {
            Self::Discovery(Discovery::Hostname(e)) if exhausted(e) => Says::Host,
            Self::Discovery(Discovery::Hostname(_)) => Says::Source,
            Self::Discovery(Discovery::Lease(why)) => why.says(),
            Self::Discovery(Discovery::Domain { cause, .. }) | Self::Fetch(Fetch::File(cause)) => {
                cause.says()
            }
            Self::Fetch(Fetch::Deadline) => Says::Time,
            #[cfg(feature = "pac")]
            Self::Fetch(Fetch::Http(error)) => of_request(error),
            #[cfg(feature = "pac")]
            Self::Fetch(Fetch::Redirect { .. }) => Says::Source,
            Self::Evaluate(why) => why.says(),
            Self::Native(why) => why.says(),
            Self::Fetch(
                Fetch::Location | Fetch::Status(_) | Fetch::ContentCoding | Fetch::TooLong,
            )
            | Self::Unreachable(_) => Says::Source,
        }
    }
}

/// What a failed request for a script says.
#[cfg(feature = "pac")]
fn of_request(error: &straumr_http::Error) -> Says {
    use straumr_dial::{ConnectReason, DialKind, TlsSetupError};
    use straumr_http::{ErrorKind as Kind, Party};
    use straumr_tls::{VerifierLimit, model::TlsWorkerFailure, tls::Error as Tls};
    match error.kind() {
        Kind::Local(_) => return Says::Host,
        Kind::PoolFull(_) => return Says::Full,
        _ => {}
    }
    // What loads the roots got no place or no thread, or ended without a result.
    if let Some(ConnectReason::Setup(why)) = error.connector()
        && matches!(&**why, TlsSetupError::Worker(_))
    {
        return Says::Host;
    }
    if let Some(DialKind::UnknownName | DialKind::NoRoute | DialKind::Invalid(_)) = error.dial() {
        // A new lookup may work immediately. Never cache this against the script.
        return Says::Here;
    }
    if error.ran_out() {
        return Says::Time;
    }
    // The handshake has threads of its own, and the kind names the server all the same.
    // Asked after the time: what came of it then is only the evidence beside a timeout.
    match error.tls() {
        Some((_, Tls::Worker(TlsWorkerFailure::SignerWaits))) => return Says::Full,
        Some((_, Tls::Worker(_))) => return Says::Host,
        Some((_, Tls::VerifierUnavailable(why))) => {
            let cause = std::error::Error::source(why);
            if matches!(cause, Some(cause) if cause.is::<VerifierLimit>()) {
                return Says::Full;
            }
        }
        _ => {}
    }
    // A TLS policy that cannot be used. The server of the script has no part in that.
    if error.kind().party() == Party::Host {
        return Says::Here;
    }
    Says::Source
}

/// What a failure to read something says. For how long it is remembered goes by this, and so
/// does whether an HTTP client is told of a failure of this host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Says {
    /// Something of what was read. The next one would find the same.
    Source,
    /// That there was too little time. A lookup that had spent a part of its own
    /// elsewhere says nothing by that.
    Time,
    /// Nothing that holds for the next one. What was to be read is not known, and neither is
    /// whether this host is to blame: the name of a server could not be looked up, for one.
    Here,
    /// That this host could not do its part. It had no thread for it or lost one, or was out of
    /// descriptors, or an engine here failed by itself.
    Host,
    /// That all places which there are for such work are taken.
    Full,
}
impl Says {
    /// How long such a failure is kept, where one that says something is kept for `ttl`. One
    /// that says nothing is for those who shared the work, and the next one tries again.
    pub(crate) fn lasts(
        self,
        budget: crate::work::Budget,
        ttl: straumr_base::time::Timeout,
    ) -> straumr_base::time::Timeout {
        use crate::work::Budget;
        match (self, budget) {
            (Self::Source, _) | (Self::Time, Budget::Whole) => ttl,
            (Self::Here | Self::Host | Self::Full, _) | (Self::Time, Budget::Shortened) => {
                straumr_base::time::Timeout::After(std::time::Duration::ZERO)
            }
        }
    }
}

/// A closed list of reasons, each with its fixed text.
macro_rules! reasons {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident => $text:literal,)* }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $($(#[$vmeta])* $variant,)*
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    $(Self::$variant => $text,)*
                })
            }
        }
    };
}

mod discovery;
mod stage;
#[cfg(feature = "http-connector")]
pub(crate) use stage::HandshakeFault;
pub(crate) use stage::Retry;

mod dial;
mod protocol;
mod script;
mod settings;
mod worker;
pub use dial::*;
pub use protocol::*;
pub use script::*;
pub use settings::*;
pub use worker::*;

reasons! {
    /// What could not be used.
    InvalidInput {
        ProxyPort => "proxy port",
        ProxyHost => "proxy host",
        ProxyLogin => "proxy URL login",
        ProxyScheme => "proxy scheme",
        SocksCredentials => "SOCKS credentials",
        TargetScheme => "target scheme",
        TargetPort => "target port",
        TargetHost => "target host",
        TargetUrl => "target URL",
        /// An empty name, one with `=`, or a zero byte, in the
        /// [environment for the helpers](crate::ResolverBuilder::helper_environment).
        HelperVariable => "environment variable for the settings helpers",
        /// That environment has no `PATH` with an absolute directory.
        HelperPath => "PATH for the settings helpers",
        EmptyRouteList => "empty route list",
        ConflictingLogin => "credentials conflict with proxy authorization",
        DuplicateProxyAuthorization => "duplicate proxy authorization",
        LoginHeaders => "header fields in a default proxy login",
        /// An entry of a [`LoginPolicy`](crate::LoginPolicy) is no host.
        LoginHost => "host in a login policy",
    }
}

reasons! {
    /// Input needed to negotiate this request.
    HandshakeInput {
        TargetHost => "target host",
        BasicCredentials => "Basic credentials",
        DigestCredentials => "Digest credentials",
        NtlmCredentials => "NTLM credentials",
        WindowsCredentials => "Windows credentials",
        RequestUri => "request URI",
        TotalLimit => "proxy total limit",
        LoginLimit => "proxy login limit",
        UnresolvedSocks4Target => "unresolved target for a socks4 proxy",
        UnresolvedSocks5Target => "unresolved target for a socks5 proxy",
    }
}
reasons! {
    /// Unsupported settings.
    UnsupportedFeature {
        BlockingClock => "a runtime-dependent clock for blocking code",
        Socks4Password => "a password for a SOCKS 4 proxy",
        SocksHeaders => "HTTP header fields for a SOCKS proxy",
        SocksPath => "a SOCKS proxy with a path",
    }
}
reasons! {
    /// An incompatibility found while negotiating a route.
    Incompatibility {
        Ipv6ThroughSocks4 => "an IPv6 target through SOCKS 4",
        ProviderScheme => "a login scheme the provider does not offer",
        NtlmWithoutUnicode => "an NTLM proxy without Unicode",
    }
}

pub type LookupResult<T> = std::result::Result<T, LookupError>;
pub type HandshakeResult<T> = std::result::Result<T, HandshakeError>;
pub(crate) type RouteResult<T> = std::result::Result<T, RouteError>;

/// Settings, target validation and script discovery. A shared settings
/// read can only retain another lookup failure.
#[non_exhaustive]
pub enum LookupError {
    /// Lookup caller or worker capacity exhausted.
    LookupCapacity,
    /// A setting, a target or a credential that cannot be used.
    Invalid(InvalidInput),
    Unsupported(UnsupportedFeature),
    /// The CONNECT authority or a field cannot be written.
    InvalidConnect(UsageError),
    /// A named environment setting could not be read as a proxy.
    InvalidEnvironment(crate::VariableProblem),
    /// A system settings source supplied an unusable proxy setting.
    InvalidSystemSettings(crate::SystemProblem),
    /// A system settings helper failed to provide readable settings.
    SettingsProgram {
        program: SettingsHelper,
        cause: SettingsProgramFailure,
    },
    /// The `kioslaverc` files of KDE could not be read.
    KdeSettings {
        root: Option<crate::DesktopRoot>,
        cause: FileFailure,
    },
    /// System Configuration of macOS did not give its proxy settings.
    MacOsSettings(NativeSettingsFailure),
    /// A shared system settings read failure.
    SystemRead(std::sync::Arc<LookupError>),
    /// The system refused the thread that would have read its settings. Nothing was read, and
    /// the next lookup tries again.
    SettingsThread(io::Error),
    /// WinHTTP could not return the current user's proxy configuration.
    WinHttpSettings(NativeSettingsFailure),
    /// A standalone `PacScript` failed or `parse_pac_result` found no usable route.
    /// Resolver lookups report script failures through [`Self::PacLookup`].
    Script(ScriptFailure),
    /// A PAC lookup failed: which script it was about, and why. All who asked while
    /// that failure was kept share the cause. Neither has an address, a path or a
    /// host name.
    PacLookup {
        discovery: PacDiscovery,
        cause: Arc<PacFailureCause>,
    },
    /// This build cannot evaluate the requested PAC script.
    MissingEngine,
    /// Discovery returned a search result for a configured script.
    NamedSearch,
    Io(io::Error),
}
impl fmt::Debug for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let one = |f: &mut fmt::Formatter<'_>, name, field: &dyn fmt::Debug| {
            f.debug_tuple(name).field(field).finish()
        };
        match self {
            Self::Invalid(what) => one(f, "Invalid", what),
            Self::InvalidConnect(why) => one(f, "InvalidConnect", why),
            Self::Unsupported(what) => one(f, "Unsupported", what),
            Self::InvalidEnvironment(variable) => one(f, "InvalidEnvironment", variable),
            Self::InvalidSystemSettings(problem) => one(f, "InvalidSystemSettings", problem),
            Self::SettingsProgram { program, cause } => f
                .debug_struct("SettingsProgram")
                .field("program", program)
                .field("cause", cause)
                .finish(),
            Self::KdeSettings { root, cause } => one(f, "KdeSettings", &(root, cause)),
            Self::MacOsSettings(why) => one(f, "MacOsSettings", why),
            Self::SystemRead(e) => one(f, "SystemRead", &straumr_base::Shown::new(&**e)),
            Self::SettingsThread(e) => one(f, "SettingsThread", &straumr_base::Shown::new(e)),
            Self::WinHttpSettings(code) => one(f, "WinHttpSettings", code),
            Self::Io(e) => one(f, "Io", &straumr_base::Shown::new(e)),
            Self::LookupCapacity => f.write_str("LookupCapacity"),
            Self::NamedSearch => f.write_str("NamedSearch"),
            Self::Script(what) => one(f, "Script", what),
            Self::PacLookup { discovery, cause } => f
                .debug_struct("PacLookup")
                .field("discovery", discovery)
                .field("cause", cause)
                .finish(),
            Self::MissingEngine => f.write_str("MissingEngine"),
        }
    }
}
impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SettingsProgram { program, cause } => write!(f, "{program}: {cause}"),
            Self::SystemRead(_) => {
                f.write_str("the proxy settings of the system could not be read")
            }
            Self::SettingsThread(_) => {
                f.write_str("there was no thread to read the proxy settings of the system")
            }
            Self::KdeSettings { root, cause } => {
                f.write_str("kioslaverc")?;
                if let Some(root) = root {
                    write!(f, " ({root})")?;
                }
                write!(f, ": {cause}")
            }
            Self::MacOsSettings(cause) => write!(f, "the proxy settings of macOS: {cause}"),
            Self::WinHttpSettings(cause) => write!(f, "Windows Internet Options: {cause}"),
            Self::InvalidSystemSettings(problem) => {
                write!(f, "invalid system proxy settings ({problem})")
            }
            Self::InvalidConnect(_) => f.write_str("the CONNECT request cannot be written"),
            Self::Invalid(what) => write!(f, "invalid {what}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::InvalidEnvironment(variable) => {
                write!(
                    f,
                    "invalid proxy environment variable {}",
                    variable.variable
                )
            }
            Self::Io(_) => f.write_str("reading proxy settings failed"),
            Self::LookupCapacity => f.write_str("proxy lookup capacity exhausted"),
            Self::NamedSearch => {
                f.write_str("proxy lookup bug: search result for a configured script")
            }
            Self::PacLookup { discovery, .. } => f.write_str(match discovery {
                PacDiscovery::Named => "the named PAC script gave no route",
                PacDiscovery::Inline => "the given PAC script gave no route",
                PacDiscovery::Wpad(None) => "discovery of a PAC script gave no route",
                PacDiscovery::Wpad(Some(WpadCandidate::Lease { index })) => {
                    return write!(
                        f,
                        "the PAC script that the network named gave no route (index {index})"
                    );
                }
                PacDiscovery::Wpad(Some(WpadCandidate::Guess { index })) => {
                    return write!(
                        f,
                        "the PAC script at a guessed address gave no route (index {index})"
                    );
                }
            }),
            Self::Script(what) => write!(f, "proxy auto-configuration failed: {what}"),
            Self::MissingEngine => {
                f.write_str("this build cannot run PAC scripts because the pac feature is off")
            }
        }
    }
}
impl std::error::Error for LookupError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidConnect(error) => Some(error),
            Self::SystemRead(error) => Some(error.as_ref()),
            Self::PacLookup { cause, .. } => Some(cause.as_ref()),
            Self::SettingsProgram { cause, .. } => cause.source(),
            Self::KdeSettings { cause, .. } => cause.source(),
            Self::MacOsSettings(cause) | Self::WinHttpSettings(cause) => cause.source(),
            Self::Script(why) => why.source(),
            Self::Io(e) | Self::SettingsThread(e) => Some(e),
            Self::Invalid(_)
            | Self::Unsupported(_)
            | Self::InvalidEnvironment(_)
            | Self::InvalidSystemSettings(_)
            | Self::LookupCapacity
            | Self::NamedSearch
            | Self::MissingEngine => None,
        }
    }
}
impl straumr_base::QuotesNobody for LookupError {}
impl LookupError {
    /// What failed, whether or not it was read for several lookups at once. Every classification
    /// goes by this, or the same failure would be another one through the shared read.
    fn unshared(&self) -> &Self {
        let mut error = self;
        while let Self::SystemRead(inner) = error {
            error = inner;
        }
        error
    }
    pub(crate) fn io_kind(&self) -> io::ErrorKind {
        let this = self.unshared();
        if this.says() == Says::Full {
            return io::ErrorKind::QuotaExceeded;
        }
        match this {
            Self::Io(e) => e.kind(),
            Self::Invalid(_)
            | Self::InvalidConnect(_)
            | Self::InvalidEnvironment(_)
            | Self::InvalidSystemSettings(_) => io::ErrorKind::InvalidInput,
            Self::Unsupported(_) | Self::MissingEngine => io::ErrorKind::Unsupported,
            // The detail is in the wrapped error; io has no kind for these.
            Self::SettingsProgram { .. }
            | Self::KdeSettings { .. }
            | Self::MacOsSettings(_)
            | Self::WinHttpSettings(_)
            | Self::SystemRead(_)
            | Self::SettingsThread(_)
            | Self::LookupCapacity
            | Self::NamedSearch
            | Self::Script(_)
            | Self::PacLookup { .. } => io::ErrorKind::Other,
        }
    }
}
impl From<LookupError> for io::Error {
    fn from(e: LookupError) -> Self {
        Self::new(e.io_kind(), e)
    }
}

impl LookupError {
    pub(crate) fn says(&self) -> Says {
        match self.unshared() {
            Self::SettingsProgram { cause, .. } => cause.says(),
            Self::KdeSettings { cause, .. } => cause.says(),
            Self::MacOsSettings(cause) | Self::WinHttpSettings(cause) => cause.says(),
            Self::Io(e) if exhausted(e) => Says::Host,
            Self::SettingsThread(_) => Says::Host,
            Self::LookupCapacity => Says::Full,
            Self::PacLookup { cause, .. } => cause.says(),
            Self::Script(cause) => cause.says(),
            Self::Invalid(_)
            | Self::InvalidConnect(_)
            | Self::Unsupported(_)
            | Self::InvalidEnvironment(_)
            | Self::InvalidSystemSettings(_)
            | Self::NamedSearch
            | Self::Io(_)
            | Self::SystemRead(_)
            | Self::MissingEngine => Says::Source,
        }
    }
    pub fn tls(&self) -> Option<(TlsPeer, &straumr_tls::tls::Error)> {
        #[cfg(feature = "pac")]
        if let Self::PacLookup { cause, .. } = self.unshared() {
            return cause
                .http()?
                .tls()
                .map(|(_, error)| (TlsPeer::PacServer, error));
        }
        None
    }
}

/// Negotiating a tunnel or authenticating a forwarded request. `Display` has nothing of a
/// cause, and `Debug` shows it if its type is `straumr_base::QuotesNobody`.
#[non_exhaustive]
pub enum HandshakeError {
    /// A setting, a target or a credential that cannot be used.
    Invalid(HandshakeInput),
    /// The CONNECT authority or a field cannot be written.
    InvalidConnect(UsageError),
    InvalidLimit(InvalidLimit),
    Unsupported(Incompatibility),
    Io(io::Error),
    /// The proxy called even the renewed Digest nonce stale. An outstanding
    /// success can lift this block without clearing the login.
    DigestRenewalExhausted {
        remembered: bool,
    },
    /// The proxy wants a login and none is configured that it accepts.
    AuthenticationRequired,
    /// Could not obtain entropy for proxy authentication.
    Entropy(straumr_base::entropy::EntropyError),
    /// The caller's Proxy-Authorization header was refused. Never remembered.
    HeaderRejected,
    /// The exchange failed without evidence against a configured password.
    ExchangeRejected,
    /// The configured password was refused. Connectors block it.
    ///
    /// Fresh, it was the proxy that refused, and no route behind this one is tried. A
    /// fresh refusal that ends a connection is heard once by
    /// [`ProxyConnector::on_failure`](crate::ProxyConnector::on_failure), so that is
    /// where to count them: an HTTP client gives one failure to every request that
    /// waited for the connection. One that a proxy which had been passed over made up
    /// for is in [`Tunnel::earlier`](crate::Tunnel::earlier), and one that did not decide
    /// in [`ConnectError::others`](crate::ConnectError::others).
    AuthenticationRejected {
        /// This connector decided it, because these credentials were refused before,
        /// by the proxy or as [`Self::LoginDenied`], and they are not sent again.
        /// Bytes of an attempt that was under way when that came to be known can
        /// have gone out all the same. See
        /// [`ProxyConnector::clear_refusals`](crate::ProxyConnector::clear_refusals).
        remembered: bool,
    },
    /// A `LoginProvider`, or whom it asked, such as a domain controller, refused the
    /// login. The proxy did not. It is remembered like a refusal by the proxy if the
    /// provider [uses](crate::LoginProvider::select) the credentials
    /// of the proxy.
    LoginDenied {
        identity: crate::LoginIdentity,
        cause: Box<dyn std::error::Error + Send + Sync>,
    },
    /// A `LoginProvider` failed for a reason of its own, as `source()` has it. What
    /// that says of a proxy or of TLS is not about this connection.
    LoginProvider(Box<dyn std::error::Error + Send + Sync>),
    /// No unused count remains for this Digest nonce.
    DigestCountExhausted,
    /// All tracked proxy login slots are occupied.
    LoginCapacity,
    /// CONNECT was answered with this status.
    Refused {
        status: straumr_http_core::Status,
    },
    /// The answer of a SOCKS proxy that did not connect.
    Socks(SocksReply),
    /// What the proxy sent broke its protocol or went over a limit.
    Protocol(ProxyViolation),
    /// A sans-IO `Handshake`, or a proxy that forwards, was driven in a way its contract
    /// forbids.
    Misuse(Misuse),
    /// An internal invariant of the connector or handshake did not hold. A bug here.
    Internal(Invariant),
    /// The proxy closed the connection during the handshake.
    Closed,
}
impl HandshakeError {
    pub(crate) const REFUSED: Self = Self::AuthenticationRejected { remembered: false };
    pub(crate) const REMEMBERED: Self = Self::AuthenticationRejected { remembered: true };
    pub(crate) const PROVIDER_FAILED: &'static str = "the login provider failed";
    pub(crate) const PROVIDER_DENIED: &'static str = "the login provider refused the login";
}
impl fmt::Debug for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let one = |f: &mut fmt::Formatter<'_>, name, field: &dyn fmt::Debug| {
            f.debug_tuple(name).field(field).finish()
        };
        match self {
            Self::Invalid(what) => one(f, "Invalid", what),
            Self::InvalidConnect(why) => one(f, "InvalidConnect", why),
            Self::InvalidLimit(why) => one(f, "InvalidLimit", why),
            Self::Unsupported(what) => one(f, "Unsupported", what),
            Self::DigestRenewalExhausted { remembered } => f
                .debug_struct("DigestRenewalExhausted")
                .field("remembered", remembered)
                .finish(),
            Self::Io(e) => one(f, "Io", &straumr_base::Shown::new(e)),
            Self::AuthenticationRequired => f.write_str("AuthenticationRequired"),
            Self::Entropy(e) => one(f, "Entropy", e),
            Self::HeaderRejected => f.write_str("HeaderRejected"),
            Self::ExchangeRejected => f.write_str("ExchangeRejected"),
            Self::AuthenticationRejected { remembered } => f
                .debug_struct("AuthenticationRejected")
                .field("remembered", remembered)
                .finish(),
            Self::LoginDenied { cause, .. } => {
                one(f, "LoginDenied", &straumr_base::Shown::new(&**cause))
            }
            Self::LoginProvider(e) => one(f, "LoginProvider", &straumr_base::Shown::new(&**e)),
            Self::DigestCountExhausted => f.write_str("DigestCountExhausted"),
            Self::LoginCapacity => f.write_str("LoginCapacity"),
            Self::Refused { status } => f.debug_struct("Refused").field("status", status).finish(),
            Self::Socks(code) => one(f, "Socks", code),
            Self::Protocol(what) => one(f, "Protocol", what),
            Self::Misuse(what) => one(f, "Misuse", what),
            Self::Internal(what) => one(f, "Internal", what),
            Self::Closed => f.write_str("Closed"),
        }
    }
}
impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimit(_) => f.write_str("a limit on the proxy's replies cannot be used"),
            Self::InvalidConnect(_) => f.write_str("the CONNECT request cannot be written"),
            Self::Invalid(what) => write!(f, "invalid {what}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::DigestRenewalExhausted { remembered: false } => {
                f.write_str("Digest nonce renewal exhausted")
            }
            Self::DigestRenewalExhausted { remembered: true } => {
                f.write_str("Digest nonce renewal was already exhausted")
            }
            Self::Io(_) => f.write_str("connection to the proxy broke"),
            Self::LoginProvider(_) => f.write_str(Self::PROVIDER_FAILED),
            Self::Entropy(_) => f.write_str("there are no random numbers for the login"),
            Self::AuthenticationRequired => f.write_str("the proxy requires authentication"),
            Self::DigestCountExhausted => f.write_str("the Digest nonce count is exhausted"),
            Self::LoginCapacity => f.write_str("proxy login capacity exhausted"),
            Self::HeaderRejected => f.write_str("the proxy refused the authorization header"),
            Self::ExchangeRejected => f.write_str("the proxy refused the login exchange"),
            Self::AuthenticationRejected { remembered: false } => {
                f.write_str("the proxy refused the login")
            }
            Self::AuthenticationRejected { remembered: true } => {
                f.write_str("these credentials were refused before, and are not sent again")
            }
            Self::LoginDenied { .. } => f.write_str(Self::PROVIDER_DENIED),
            Self::Refused { status } => {
                write!(f, "the proxy refused the tunnel with HTTP {status}")
            }
            Self::Socks(reply) => write!(f, "the proxy refused the tunnel ({reply})"),
            Self::Protocol(what @ ProxyViolation::HttpResponse(HttpRule::OverLimit(_))) => {
                what.fmt(f)
            }
            Self::Protocol(what) => write!(f, "proxy protocol error: {what}"),
            Self::Misuse(what) => write!(f, "proxy misuse: {what}"),
            Self::Internal(what) => write!(f, "proxy handshake bug: {what}"),
            Self::Closed => f.write_str("the proxy closed the connection during setup"),
        }
    }
}
impl std::error::Error for HandshakeError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidConnect(error) => Some(error),
            Self::InvalidLimit(error) => Some(error),
            Self::Protocol(ProxyViolation::HttpResponse(error)) => Some(error),
            Self::Entropy(error) => Some(error),
            Self::LoginProvider(error) | Self::LoginDenied { cause: error, .. } => Some(&**error),
            Self::Io(e) => Some(e),
            Self::Invalid(_)
            | Self::Unsupported(_)
            | Self::AuthenticationRequired
            | Self::AuthenticationRejected { .. }
            | Self::HeaderRejected
            | Self::ExchangeRejected
            | Self::DigestRenewalExhausted { .. }
            | Self::DigestCountExhausted
            | Self::LoginCapacity
            | Self::Refused { .. }
            | Self::Socks(_)
            | Self::Protocol(_)
            | Self::Misuse(_)
            | Self::Internal(_)
            | Self::Closed => None,
        }
    }
}
impl straumr_base::QuotesNobody for HandshakeError {}
impl From<HandshakeError> for io::Error {
    fn from(e: HandshakeError) -> Self {
        Self::new(e.io_kind(), e)
    }
}

/// What failed on one route, before TLS with the origin.
#[non_exhaustive]
pub enum RouteError {
    /// Looking up or reaching `target` failed, and `source` says whose failure
    /// that was.
    ///
    /// After [`DialError::Local`], such as an option that cannot be set, a local
    /// policy or a resource that ran out, no route behind this one is tried. After the
    /// others one can be, if no proxy has answered yet. [`DialError::NoRoute`] says nothing
    /// about a proxy, which is not marked down for it. A dial that the time cut short is [`Self::Timeout`].
    #[non_exhaustive]
    Dial {
        target: DialTarget,
        step: DialStep,
        source: DialFailure,
    },
    /// Local socket setup failed after the tunnel was established.
    BlockingSetup(io::Error),
    /// A blocking caller needed a socket and the network returned a custom stream.
    BlockingStream,
    /// The time ran out in `step`, the last one that began in time.
    Timeout {
        step: RouteStep,
        /// Whose limit it was.
        limit: TimeLimit,
        /// The last observed wait when a lookup or socket attempt was interrupted.
        waiting: Option<straumr_dial::socket::DialWait>,
    },
    /// The TLS policy for an `https://` proxy could not build a session: its
    /// roots failed to load, or its factory or the session setup failed. A
    /// setting that cannot be used, so the dial it was for is not made and
    /// no route behind this one is tried.
    ProxyTlsSetup(std::sync::Arc<straumr_dial::TlsSetupError>),
    /// TLS to an `https://` proxy failed, for the reason in `fault`: in the
    /// handshake, or while the tunnel was asked for. Only a
    /// [`ProxyTlsFault::Transport`] failure can fall through to the next route.
    ProxyTls {
        source: io::Error,
        fault: ProxyTlsFault,
    },
    Handshake(HandshakeError),
}
impl fmt::Debug for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let one = |f: &mut fmt::Formatter<'_>, name, field: &dyn fmt::Debug| {
            f.debug_tuple(name).field(field).finish()
        };
        match self {
            Self::Dial {
                target,
                step,
                source,
            } => f
                .debug_struct("Dial")
                .field("target", target)
                .field("step", step)
                .field("source", source)
                .finish(),
            Self::BlockingStream => f.write_str("BlockingStream"),
            Self::BlockingSetup(e) => one(f, "BlockingSetup", &straumr_base::Shown::new(e)),
            Self::Timeout { step, limit, .. } => f
                .debug_struct("Timeout")
                .field("step", step)
                .field("limit", limit)
                .finish(),
            Self::ProxyTlsSetup(e) => one(f, "ProxyTlsSetup", e),
            Self::ProxyTls { source, fault } => f
                .debug_struct("ProxyTls")
                .field("source", &straumr_base::Shown::new(source))
                .field("fault", fault)
                .finish(),
            Self::Handshake(error) => one(f, "Handshake", error),
        }
    }
}
impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dial { target, step, .. } => f.write_str(match (target, step) {
                (DialTarget::Origin, DialStep::Lookup) => "the origin could not be looked up",
                (DialTarget::Origin, DialStep::Connect) => {
                    "no connection to the origin could be made"
                }
                (DialTarget::Proxy, DialStep::Lookup) => "the proxy could not be looked up",
                (DialTarget::Proxy, DialStep::Connect) => {
                    "no connection to the proxy could be made"
                }
            }),
            Self::BlockingStream => {
                f.write_str("the network gave blocking code a stream without a socket")
            }
            Self::BlockingSetup(_) => {
                f.write_str("could not configure the tunnel for blocking I/O")
            }
            Self::Timeout { step, .. } => write!(f, "the time ran out {step}"),
            Self::ProxyTlsSetup(_) => f.write_str("the TLS settings for the proxy cannot be used"),
            Self::ProxyTls { .. } => f.write_str("TLS to the proxy failed"),
            Self::Handshake(_) => f.write_str("proxy handshake failed"),
        }
    }
}
impl std::error::Error for RouteError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Dial { source, .. } => Some(source.error()),
            Self::ProxyTlsSetup(e) => Some(e.as_ref()),
            Self::BlockingSetup(e) | Self::ProxyTls { source: e, .. } => Some(e),
            Self::Timeout { .. } | Self::BlockingStream => None,
            Self::Handshake(error) => Some(error),
        }
    }
}
impl straumr_base::QuotesNobody for RouteError {}
impl RouteError {
    pub(crate) fn io_kind(&self) -> io::ErrorKind {
        match self {
            Self::Dial { source, .. } => source.error().io_kind(),
            Self::BlockingSetup(e) => e.kind(),
            Self::BlockingStream => io::ErrorKind::Unsupported,
            Self::Timeout { .. } => io::ErrorKind::TimedOut,
            Self::ProxyTlsSetup(_) => io::ErrorKind::InvalidInput,
            Self::ProxyTls { .. } => io::ErrorKind::Other,
            Self::Handshake(error) => error.io_kind(),
        }
    }
}
impl From<RouteError> for io::Error {
    fn from(e: RouteError) -> Self {
        Self::new(e.io_kind(), e)
    }
}

impl From<HandshakeError> for RouteError {
    fn from(error: HandshakeError) -> Self {
        Self::Handshake(error)
    }
}

#[cfg(test)]
mod tests;
