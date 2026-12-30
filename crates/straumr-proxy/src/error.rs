use std::{fmt, io, sync::Arc};
use straumr_http::{SafeDebug, TlsPeer, socket::DialError};
use straumr_http_core::{InvalidLimit, PeerError, UsageError};
use straumr_time::SocksReply;
use straumr_time::tcp::exhausted;

/// Why a lookup or a connection failed. A message never quotes a URL, a
/// credential, a script or anything a proxy sent. A source is the error of
/// the layer below, including whatever a custom `TlsPolicy` or `LoginProvider`
/// puts in its own. `Debug` shows of such an error only its `io::ErrorKind`.
///
/// Every reason is a closed type, so callers branch on it and `Display` is a
/// function of it. The variant names whose fault it was: the origin, the
/// proxy (`ProxyTls`, `Io`, `Closed`, `Protocol`, refusals), local settings,
/// the caller (`Misuse`) or a PAC script. For a failed dial its source does.
/// Which proxy it was, and what went wrong on other routes, is in the
/// [`ConnectError`](crate::ConnectError) around it.
#[non_exhaustive]
pub enum Error {
    /// Lookup caller or worker capacity exhausted.
    LookupCapacity,
    /// A setting, a target or a credential that cannot be used.
    Invalid(InvalidInput),
    /// The CONNECT authority or a field cannot be written.
    InvalidConnect(UsageError),
    InvalidLimit(InvalidLimit),
    Unsupported(UnsupportedFeature),
    /// Looking up or reaching `target` failed, and `source` says whose failure
    /// that was.
    ///
    /// After [`DialError::Local`], such as an option that cannot be set, a local
    /// policy or a resource that ran out, no route behind this one is tried. After the
    /// others one can be, if no proxy has answered yet. [`DialError::NoRoute`] says nothing
    /// about a proxy, which is not marked down for it. A dial that the time cut short is [`Error::Timeout`].
    Dial {
        target: DialTarget,
        step: DialStep,
        source: DialError,
    },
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
    SystemRead(std::sync::Arc<Error>),
    /// The system refused the thread that would have read its settings. Nothing was read, and
    /// the next lookup tries again.
    SettingsThread(io::Error),
    /// WinHTTP could not return the current user's proxy configuration.
    WinHttpSettings(NativeSettingsFailure),
    /// The connection broke after it was made. Whatever kind of error that is, it
    /// is the end of this connection.
    Io(io::Error),
    /// Local socket setup failed after the tunnel was established.
    BlockingSetup(io::Error),
    /// The proxy called even the renewed Digest nonce stale. An outstanding
    /// success can lift this block without clearing the login.
    DigestRenewalExhausted {
        remembered: bool,
    },
    /// The stream given to [`drive`](crate::drive) is not ready, its own time
    /// limit for one call ran out, or it has put the operation off
    /// ([`straumr_time::is_deferred`] tells). Nothing has failed: call `drive` again with the
    /// same stream and handshake, on a later turn if the operation was put off. Until
    /// then there is no tunnel.
    NotReady(io::Error),
    /// The time ran out in `step`, the last one that began in time.
    Timeout {
        step: ConnectStep,
        /// Whose limit it was.
        limit: TimeLimit,
        /// Only the part of that time was over that this route had, since there
        /// were others to try. It can have been waited for beside them until one opened or
        /// failed for good.
        shared_out: bool,
    },
    /// The TLS policy for an `https://` proxy could not build a session: its
    /// roots failed to load, or its factory or the session setup failed. A
    /// setting that cannot be used, so the dial it was for is not made and
    /// no route behind this one is tried.
    ProxyTlsSetup(io::Error),
    /// TLS to an `https://` proxy failed, for the reason in `fault`: in the
    /// handshake, or while the tunnel was asked for. Only a
    /// [`ProxyTlsFault::Transport`] failure can fall through to the next route.
    ProxyTls {
        source: io::Error,
        fault: ProxyTlsFault,
    },
    /// The TLS policy for the origin could not build a session, for the same
    /// reasons. No route was tried.
    OriginTlsSetup(io::Error),
    /// TLS to the origin failed, over a tunnel or a direct connection.
    OriginTls(io::Error),
    /// The proxy wants a login and none is configured that it accepts.
    AuthenticationRequired,
    /// Could not obtain entropy for proxy authentication.
    Entropy(straumr_crypto::rng::RngError),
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
        /// by the proxy or as [`Error::LoginDenied`], and they are not sent again.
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
}
impl Error {
    pub(crate) const REFUSED: Self = Self::AuthenticationRejected { remembered: false };
    pub(crate) const REMEMBERED: Self = Self::AuthenticationRejected { remembered: true };
    pub(crate) const PROVIDER_FAILED: &'static str = "the login provider failed";
    pub(crate) const PROVIDER_DENIED: &'static str = "the login provider refused the login";

    /// The TLS error behind this one, and whose TLS it is. `None` also if the
    /// connection under it failed, and for an [`Error::Io`], since the stream it
    /// comes from can be anybody's. For [`Error::PacLookup`] it is
    /// [`TlsPeer::PacServer`]: the server of the script, and nobody on the way to
    /// the target.
    pub fn tls(&self) -> Option<(TlsPeer, &straumr_tls::tls::Error)> {
        let (peer, error) = match self.failure() {
            Failure::Origin(Some(error)) => (TlsPeer::Origin, error),
            Failure::Route(RouteFault::ProxyTls(Some(source))) => (TlsPeer::Proxy, source),
            // To the client that fetched it, that server was the origin.
            #[cfg(feature = "pac")]
            Failure::Lookup(Lookup::Pac(cause)) => {
                return cause
                    .http()?
                    .tls()
                    .map(|(_, error)| (TlsPeer::PacServer, error));
            }
            _ => return None,
        };
        Some((peer, straumr_tls::tls::Error::of(error)?))
    }

    /// Whether the connection failed without a definitive peer or local error.
    pub(crate) fn unreachable(&self) -> bool {
        match self {
            Self::Timeout { .. } | Self::Closed | Self::Io(_) => true,
            // Attempt::undialled turns Expired into a Timeout if the cutoff passed,
            // or a local failure otherwise. A bare Expired has no cutoff evidence
            // to justify another route or count against the proxy.
            Self::Dial { source, .. } => matches!(
                source,
                DialError::Unreachable(_) | DialError::Silent(_) | DialError::NoRoute(_)
            ),
            Self::ProxyTls { fault, .. } => *fault == ProxyTlsFault::Transport,
            Self::ProxyTlsSetup(_)
            | Self::BlockingSetup(_)
            | Self::NotReady(_)
            | Self::Invalid(_)
            | Self::InvalidConnect(_)
            | Self::InvalidLimit(_)
            | Self::Unsupported(_)
            | Self::InvalidEnvironment(_)
            | Self::InvalidSystemSettings(_)
            | Self::SettingsProgram { .. }
            | Self::KdeSettings { .. }
            | Self::MacOsSettings(_)
            | Self::WinHttpSettings(_)
            | Self::SystemRead(_)
            | Self::SettingsThread(_)
            | Self::OriginTls(_)
            | Self::OriginTlsSetup(_)
            | Self::LoginProvider(_)
            | Self::AuthenticationRequired
            | Self::Entropy(_)
            | Self::AuthenticationRejected { .. }
            | Self::HeaderRejected
            | Self::ExchangeRejected
            | Self::LoginDenied { .. }
            | Self::DigestRenewalExhausted { .. }
            | Self::DigestCountExhausted
            | Self::LookupCapacity
            | Self::LoginCapacity
            | Self::Refused { .. }
            | Self::Socks(_)
            | Self::Protocol(_)
            | Self::Misuse(_)
            | Self::Internal(_)
            | Self::Script(_)
            | Self::PacLookup { .. }
            | Self::MissingEngine => false,
        }
    }
}

// A settings reader can forward any error from another resolver.
impl Error {
    pub(crate) fn says(&self) -> Says {
        match self {
            Self::SystemRead(inner) => inner.says(),
            Self::SettingsProgram { cause, .. } => cause.says(),
            Self::KdeSettings { cause, .. } => cause.says(),
            Self::MacOsSettings(cause) | Self::WinHttpSettings(cause) => cause.says(),
            Self::Io(e) if exhausted(e) => Says::Here,
            // What this host or this process lacks, and policies that cannot be used.
            Self::SettingsThread(_)
            | Self::LookupCapacity
            | Self::LoginCapacity
            | Self::LoginProvider(_)
            | Self::DigestCountExhausted
            | Self::Entropy(_)
            | Self::BlockingSetup(_)
            | Self::ProxyTlsSetup(_)
            | Self::OriginTlsSetup(_)
            | Self::Dial {
                source: DialError::Local(_),
                ..
            } => Says::Here,
            Self::PacLookup { cause, .. } => cause.says(),
            Self::Script(cause) => cause.says(),
            Self::Timeout { .. } => Says::Time,
            Self::Closed
            | Self::Io(_)
            | Self::Dial { .. }
            | Self::ProxyTls { .. }
            | Self::NotReady(_)
            | Self::Invalid(_)
            | Self::InvalidConnect(_)
            | Self::InvalidLimit(_)
            | Self::Unsupported(_)
            | Self::InvalidEnvironment(_)
            | Self::InvalidSystemSettings(_)
            | Self::OriginTls(_)
            | Self::AuthenticationRequired
            | Self::AuthenticationRejected { .. }
            | Self::HeaderRejected
            | Self::ExchangeRejected
            | Self::LoginDenied { .. }
            | Self::DigestRenewalExhausted { .. }
            | Self::Refused { .. }
            | Self::Socks(_)
            | Self::Protocol(_)
            | Self::Misuse(_)
            | Self::Internal(_)
            | Self::MissingEngine => Says::Source,
        }
    }
}

impl ScriptFailure {
    fn says(&self) -> Says {
        match self {
            Self::LoadTimeout => Says::Time,
            // A worker can panic during the initial load too.
            Self::Engine
            | Self::DiscoveryInputs
            | Self::WorkerCapacity
            | Self::WorkerStart(_)
            | Self::Limit
            | Self::BudgetSpent
            | Self::CacheCapacity => Says::Here,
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
            Self::Discovery(Discovery::Hostname(e)) if exhausted(e) => Says::Here,
            Self::Discovery(Discovery::Hostname(_)) => Says::Source,
            Self::Discovery(Discovery::Lease(why)) => why.says(),
            Self::Discovery(Discovery::Domain { cause, .. }) | Self::Fetch(Fetch::File(cause)) => {
                cause.says()
            }
            Self::Fetch(Fetch::Deadline) => Says::Time,
            #[cfg(feature = "pac")]
            Self::Fetch(Fetch::Http(error)) if ran_out(error) => Says::Time,
            // A TLS policy that cannot be used, or a host that lacks something. The server
            // of the script has no part in either.
            #[cfg(feature = "pac")]
            Self::Fetch(Fetch::Http(error))
                if matches!(
                    error.kind(),
                    straumr_http::ErrorKind::TlsSetup | straumr_http::ErrorKind::Local(_)
                ) =>
            {
                Says::Here
            }
            #[cfg(feature = "pac")]
            Self::Fetch(Fetch::Http(_) | Fetch::Redirect { .. }) => Says::Source,
            Self::Evaluate(why) => why.says(),
            Self::Native(why) => why.says(),
            Self::Fetch(
                Fetch::Location | Fetch::Status(_) | Fetch::ContentCoding | Fetch::TooLong,
            )
            | Self::Unreachable(_) => Says::Source,
        }
    }
}

#[cfg(feature = "pac")]
pub(crate) fn ran_out(error: &straumr_http::Error) -> bool {
    use straumr_http::{ErrorKind, socket::DialError};
    matches!(
        error.kind(),
        ErrorKind::TotalTimeout | ErrorKind::ConnectTimeout
    ) || matches!(dial(error), Some(DialError::Silent(_) | DialError::Expired))
}
#[cfg(feature = "pac")]
pub(crate) fn dial(error: &straumr_http::Error) -> Option<&straumr_http::socket::DialError> {
    std::error::Error::source(error)?.downcast_ref()
}
/// What a failure to read something says, and so for how long it is remembered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Says {
    /// Something of what was read. The next one would find the same.
    Source,
    /// That there was too little time. A lookup that had spent a part of its own
    /// elsewhere says nothing by that.
    Time,
    /// Something of this process or this host alone, such as that it is out of descriptors.
    Here,
}
impl Says {
    pub(crate) fn retention(self, budget: crate::work::Budget) -> crate::work::Retention {
        use crate::work::{Budget, Retention::*};
        match (self, budget) {
            (Self::Source, _) | (Self::Time, Budget::Whole) => Keep,
            (Self::Here, _) | (Self::Time, Budget::Shortened) => Retry,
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

mod stage;
pub(crate) use stage::{Failure, Lookup, RouteFault};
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
        BasicCredentials => "Basic credentials",
        SocksCredentials => "SOCKS credentials",
        DigestCredentials => "Digest credentials",
        NtlmCredentials => "NTLM credentials",
        WindowsCredentials => "Windows credentials",
        SspiTokenLength => "SSPI token length",
        TargetScheme => "target scheme",
        TargetPort => "target port",
        TargetHost => "target host",
        TargetUrl => "target URL",
        /// An empty name, one with `=`, or a zero byte, in the
        /// [environment for the helpers](crate::ResolverBuilder::helper_environment).
        HelperVariable => "environment variable for the settings helpers",
        /// That environment has no `PATH` with an absolute directory.
        HelperPath => "PATH for the settings helpers",
        /// The request URI a Digest answer covers cannot go in a header.
        RequestUri => "request URI",
        EmptyRouteList => "empty route list",
        ConflictingLogin => "credentials conflict with proxy authorization",
        DuplicateProxyAuthorization => "duplicate proxy authorization",
        TotalLimit => "proxy total limit",
        LoginLimit => "proxy login limit",
        LoginHeaders => "header fields in a default proxy login",
        /// An entry of a [`LoginPolicy`](crate::LoginPolicy) is no host.
        LoginHost => "host in a login policy",
        UnresolvedSocks4Target => "unresolved target for a socks4 proxy",
        UnresolvedSocks5Target => "unresolved target for a socks5 proxy",
    }
}

/// What this build or this proxy cannot do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UnsupportedFeature {
    Socks4Password,
    SocksPath,
    SocksHeaders,
    Ipv6ThroughSocks4,
    /// A `LoginProvider` was asked for a scheme it does not offer.
    ProviderScheme,
    NtlmWithoutUnicode,
    /// Blocking code needs a socket, and a [`Network`](crate::Network) gave a stream that
    /// is none.
    BlockingStream,
}
impl fmt::Display for UnsupportedFeature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Socks4Password => "a password for a SOCKS 4 proxy",
            Self::SocksHeaders => "HTTP header fields for a SOCKS proxy",
            Self::SocksPath => "a SOCKS proxy with a path",
            Self::Ipv6ThroughSocks4 => "an IPv6 target through SOCKS 4",
            Self::ProviderScheme => "a login scheme the provider does not offer",
            Self::NtlmWithoutUnicode => "an NTLM proxy without Unicode",
            Self::BlockingStream => "a stream without a socket for blocking code",
        })
    }
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let one = |f: &mut fmt::Formatter<'_>, name, field: &dyn fmt::Debug| {
            f.debug_tuple(name).field(field).finish()
        };
        match self {
            Self::Invalid(what) => one(f, "Invalid", what),
            Self::InvalidConnect(why) => one(f, "InvalidConnect", why),
            Self::InvalidLimit(why) => one(f, "InvalidLimit", why),
            Self::Unsupported(what) => one(f, "Unsupported", what),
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
            Self::InvalidEnvironment(variable) => one(f, "InvalidEnvironment", variable),
            Self::InvalidSystemSettings(problem) => one(f, "InvalidSystemSettings", problem),
            Self::SettingsProgram { program, cause } => f
                .debug_struct("SettingsProgram")
                .field("program", program)
                .field("cause", cause)
                .finish(),
            Self::KdeSettings { root, cause } => one(f, "KdeSettings", &(root, cause)),
            Self::MacOsSettings(why) => one(f, "MacOsSettings", why),
            Self::SystemRead(e) => one(f, "SystemRead", e),
            Self::SettingsThread(e) => one(f, "SettingsThread", &SafeDebug(e)),
            Self::WinHttpSettings(code) => one(f, "WinHttpSettings", code),
            Self::BlockingSetup(e) => one(f, "BlockingSetup", &SafeDebug(e)),
            Self::DigestRenewalExhausted { remembered } => f
                .debug_struct("DigestRenewalExhausted")
                .field("remembered", remembered)
                .finish(),
            Self::Io(e) => one(f, "Io", &SafeDebug(e)),
            Self::NotReady(e) => one(f, "NotReady", &SafeDebug(e)),
            Self::Timeout {
                step,
                limit,
                shared_out,
            } => f
                .debug_struct("Timeout")
                .field("step", step)
                .field("limit", limit)
                .field("shared_out", shared_out)
                .finish(),
            Self::ProxyTlsSetup(e) => one(f, "ProxyTlsSetup", &SafeDebug(e)),
            Self::ProxyTls { source, fault } => f
                .debug_struct("ProxyTls")
                .field("source", &SafeDebug(source))
                .field("fault", fault)
                .finish(),
            Self::OriginTlsSetup(e) => one(f, "OriginTlsSetup", &SafeDebug(e)),
            Self::OriginTls(e) => one(f, "OriginTls", &SafeDebug(e)),
            Self::AuthenticationRequired => f.write_str("AuthenticationRequired"),
            Self::Entropy(e) => one(f, "Entropy", e),
            Self::HeaderRejected => f.write_str("HeaderRejected"),
            Self::ExchangeRejected => f.write_str("ExchangeRejected"),
            Self::AuthenticationRejected { remembered } => f
                .debug_struct("AuthenticationRejected")
                .field("remembered", remembered)
                .finish(),
            Self::LoginDenied { .. } => f.write_str("LoginDenied(..)"),
            Self::LoginProvider(_) => f.write_str("LoginProvider(..)"),
            Self::DigestCountExhausted => f.write_str("DigestCountExhausted"),
            Self::LookupCapacity => f.write_str("LookupCapacity"),
            Self::LoginCapacity => f.write_str("LoginCapacity"),
            Self::Refused { status } => f.debug_struct("Refused").field("status", status).finish(),
            Self::Socks(code) => one(f, "Socks", code),
            Self::Protocol(what) => one(f, "Protocol", what),
            Self::Misuse(what) => one(f, "Misuse", what),
            Self::Internal(what) => one(f, "Internal", what),
            Self::Closed => f.write_str("Closed"),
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

impl fmt::Display for Error {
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
            Self::InvalidLimit(_) => f.write_str("a limit on the proxy's replies cannot be used"),
            Self::InvalidConnect(_) => f.write_str("the CONNECT request cannot be written"),
            Self::Invalid(what) => write!(f, "invalid {what}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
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
            Self::InvalidEnvironment(variable) => {
                write!(
                    f,
                    "invalid proxy environment variable {}",
                    variable.variable
                )
            }
            Self::BlockingSetup(_) => {
                f.write_str("could not configure the tunnel for blocking I/O")
            }
            Self::DigestRenewalExhausted { remembered: false } => {
                f.write_str("Digest nonce renewal exhausted")
            }
            Self::DigestRenewalExhausted { remembered: true } => {
                f.write_str("Digest nonce renewal was already exhausted")
            }
            Self::Io(_) => f.write_str("connection to the proxy broke"),
            Self::NotReady(_) => f.write_str("the stream to the proxy is not ready"),
            Self::Timeout { step, .. } => write!(f, "the time ran out {step}"),
            Self::ProxyTlsSetup(_) => f.write_str("the TLS settings for the proxy cannot be used"),
            Self::ProxyTls { .. } => f.write_str("TLS to the proxy failed"),
            Self::OriginTlsSetup(_) => {
                f.write_str("the TLS settings for the origin cannot be used")
            }
            Self::OriginTls(_) => f.write_str("TLS to the origin failed"),
            Self::LoginProvider(_) => f.write_str(Self::PROVIDER_FAILED),
            Self::Entropy(_) => f.write_str("there are no random numbers for the login"),
            Self::AuthenticationRequired => f.write_str("the proxy requires authentication"),
            Self::DigestCountExhausted => f.write_str("the Digest nonce count is exhausted"),
            Self::LookupCapacity => f.write_str("proxy lookup capacity exhausted"),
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
            Self::Protocol(what @ ProxyViolation::HttpResponse(PeerError::OverLimit(_))) => {
                what.fmt(f)
            }
            Self::Protocol(what) => write!(f, "proxy protocol error: {what}"),
            Self::Misuse(what) => write!(f, "proxy misuse: {what}"),
            Self::Internal(Invariant::EmptyPlan) => f.write_str("proxy connector bug: empty plan"),
            Self::Internal(what) => write!(f, "proxy handshake bug: {what}"),
            Self::Closed => f.write_str("the proxy closed the connection during setup"),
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
impl std::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidConnect(error) => Some(error),
            Self::InvalidLimit(error) => Some(error),
            Self::Protocol(ProxyViolation::HttpResponse(error)) => Some(error),
            Self::SystemRead(error) => Some(error.as_ref()),
            Self::Entropy(error) => Some(error),
            Self::LoginProvider(error) | Self::LoginDenied { cause: error, .. } => Some(&**error),
            Self::PacLookup { cause, .. } => Some(cause.as_ref()),
            Self::SettingsProgram { cause, .. } => cause.source(),
            Self::KdeSettings { cause, .. } => cause.source(),
            Self::MacOsSettings(cause) | Self::WinHttpSettings(cause) => cause.source(),
            Self::Script(why) => why.source(),
            Self::Dial { source, .. } => Some(source),
            Self::Io(e)
            | Self::BlockingSetup(e)
            | Self::SettingsThread(e)
            | Self::NotReady(e)
            | Self::OriginTls(e)
            | Self::OriginTlsSetup(e)
            | Self::ProxyTlsSetup(e)
            | Self::ProxyTls { source: e, .. } => Some(e),
            Self::Invalid(_)
            | Self::Unsupported(_)
            | Self::InvalidEnvironment(_)
            | Self::InvalidSystemSettings(_)
            | Self::Timeout { .. }
            | Self::AuthenticationRequired
            | Self::AuthenticationRejected { .. }
            | Self::HeaderRejected
            | Self::ExchangeRejected
            | Self::DigestRenewalExhausted { .. }
            | Self::DigestCountExhausted
            | Self::LookupCapacity
            | Self::LoginCapacity
            | Self::Refused { .. }
            | Self::Socks(_)
            | Self::Protocol(_)
            | Self::Misuse(_)
            | Self::Internal(_)
            | Self::Closed
            | Self::MissingEngine => None,
        }
    }
}
impl Error {
    pub(crate) fn io_kind(&self) -> io::ErrorKind {
        match self {
            Self::Dial { source, .. } => {
                source.io().map_or(io::ErrorKind::TimedOut, io::Error::kind)
            }
            Self::Io(e) | Self::BlockingSetup(e) | Self::NotReady(e) => e.kind(),
            Self::Timeout { .. } => io::ErrorKind::TimedOut,
            Self::Closed => io::ErrorKind::UnexpectedEof,
            Self::Invalid(_)
            | Self::InvalidConnect(_)
            | Self::InvalidLimit(_)
            | Self::InvalidEnvironment(_)
            | Self::InvalidSystemSettings(_)
            | Self::ProxyTlsSetup(_)
            | Self::OriginTlsSetup(_)
            | Self::Misuse(_) => io::ErrorKind::InvalidInput,
            Self::Unsupported(_) | Self::MissingEngine => io::ErrorKind::Unsupported,
            Self::Protocol(_) => io::ErrorKind::InvalidData,
            Self::AuthenticationRequired
            | Self::AuthenticationRejected { .. }
            | Self::HeaderRejected
            | Self::ExchangeRejected
            | Self::LoginDenied { .. } => io::ErrorKind::PermissionDenied,
            Self::Refused { .. } | Self::Socks(_) => io::ErrorKind::ConnectionRefused,
            Self::DigestRenewalExhausted { .. }
            | Self::DigestCountExhausted
            | Self::LookupCapacity
            | Self::LoginCapacity => io::ErrorKind::QuotaExceeded,
            // The detail is in the wrapped error; io has no kind for these.
            Self::SettingsProgram { .. }
            | Self::KdeSettings { .. }
            | Self::MacOsSettings(_)
            | Self::WinHttpSettings(_)
            | Self::SystemRead(_)
            | Self::SettingsThread(_)
            | Self::ProxyTls { .. }
            | Self::OriginTls(_)
            | Self::LoginProvider(_)
            | Self::Entropy(_)
            | Self::Internal(_)
            | Self::Script(_)
            | Self::PacLookup { .. } => io::ErrorKind::Other,
        }
    }
}
impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        Self::new(e.io_kind(), e)
    }
}

#[cfg(test)]
mod tests;
