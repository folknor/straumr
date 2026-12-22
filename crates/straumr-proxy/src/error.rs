use std::{fmt, io};
use straumr_http::{SafeDebug, TlsPeer, socket::DialError};
use straumr_http_core::{InvalidLimit, PeerError, UsageError};

/// Why a lookup or a connection failed. A message never quotes a URL, a
/// credential, a script or anything a proxy sent. A source is the error of
/// the layer below, including whatever a custom `TlsPolicy` or `LoginProvider`
/// puts in its own. `Debug` shows of such an error only its `io::ErrorKind`.
///
/// Every reason is a closed type, so callers branch on it and `Display` is a
/// function of it. The variant names whose fault it was: the origin, the
/// proxy (`ProxyTls`, `Io`, `Closed`, `Protocol`, refusals), local settings,
/// the caller (`Misuse`) or a PAC script. For a failed dial its source does.
#[non_exhaustive]
pub enum Error {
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
    /// policy or a resource that ran out, no other route is tried. After the others
    /// one can be, if no proxy has answered yet. [`DialError::NoRoute`] says nothing
    /// about a proxy, which is not marked down for it. A dial that the time cut short is [`Error::Timeout`].
    Dial {
        target: DialTarget,
        source: DialError,
    },
    /// A named environment setting could not be read as a proxy.
    InvalidEnvironment(crate::ProxyVariable),
    /// A system settings source supplied an unusable proxy setting.
    InvalidSystemSettings(crate::Origin),
    /// A system settings helper failed to provide readable settings.
    SettingsProgram {
        program: SettingsHelper,
        cause: SettingsProgramFailure,
    },
    /// Reading KDE's proxy configuration failed.
    KdeSettings(io::Error),
    /// A cached system settings read failure.
    SystemRead(std::sync::Arc<Error>),
    /// WinHTTP could not return the current user's proxy configuration.
    WinHttpSettings(u32),
    /// The connection broke after it was made.
    Io(io::Error),
    Timeout,
    /// The TLS policy for an `https://` proxy could not build a session: its
    /// roots failed to load, or its factory or the session setup failed. A
    /// setting that cannot be used, so the dial it was for is not made and
    /// no other route is tried.
    ProxyTlsSetup(io::Error),
    /// TLS to an `https://` proxy failed, for the reason in `fault`: in the
    /// handshake, or while the tunnel was asked for. Only a
    /// [`ProxyTlsFault::Transport`] failure can fall through to another route.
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
    Entropy(straumr_tls::rng::RngError),
    /// The proxy refused the credentials. Also returned without dialling
    /// while the refusal is remembered. See `ProxyConnector::clear_refusals`.
    AuthenticationRejected,
    /// A `LoginProvider` failed for a reason of its own, as `source()` has it. What
    /// that says of a proxy or of TLS is not about this connection.
    LoginProvider(Box<dyn std::error::Error + Send + Sync>),
    /// All tracked proxy login slots are occupied.
    LoginCapacity,
    /// CONNECT was answered with this status.
    Refused {
        status: straumr_http_core::Status,
    },
    /// The reply code of a SOCKS proxy that did not connect.
    Socks(u8),
    /// What the proxy sent broke its protocol or went over a limit.
    Protocol(ProxyViolation),
    /// A sans-IO `Handshake` was driven in a way its contract forbids.
    Misuse(Misuse),
    /// An internal invariant of the handshake did not hold. A bug here.
    Internal(Invariant),
    /// The proxy closed the connection during the handshake.
    Closed,
    /// A PAC script could not be loaded, failed, or named nothing usable.
    Script(ScriptFailure),
    /// The system PAC engine (WinHTTP or CFNetwork) failed.
    NativePac(NativePacFailure),
    /// A PAC lookup failed, with its discovery source and redacted cause.
    PacLookup {
        discovery: PacDiscovery,
        cause: PacFailureCause,
    },
    /// The settings name a PAC script and this build cannot run one.
    MissingEngine,
}
impl Error {
    pub(crate) fn origin_dial(e: DialError) -> Self {
        Self::dial(DialTarget::Origin, e)
    }
    pub(crate) fn proxy_dial(e: DialError) -> Self {
        Self::dial(DialTarget::Proxy, e)
    }
    fn dial(target: DialTarget, source: DialError) -> Self {
        match source {
            DialError::Expired => Self::Timeout,
            source => Self::Dial { target, source },
        }
    }

    /// The TLS error behind this one, and whose TLS it is. `None` also if the
    /// connection under it failed, and for an [`Error::Io`], since the stream it
    /// comes from can be anybody's.
    pub fn tls(&self) -> Option<(TlsPeer, &straumr_tls::tls::Error)> {
        let (peer, error) = match self {
            Self::OriginTls(error) => (TlsPeer::Origin, error),
            Self::ProxyTls { source, .. } => (TlsPeer::Proxy, source),
            _ => return None,
        };
        Some((peer, straumr_tls::tls::Error::of(error)?))
    }

    /// Whether the connection failed without a definitive peer or local error.
    pub(crate) fn unreachable(&self) -> bool {
        match self {
            Self::Timeout | Self::Closed | Self::Io(_) => true,
            // What is not known to be the peer's or the network's is final.
            Self::Dial { source, .. } => matches!(
                source,
                DialError::Unreachable(_) | DialError::Silent(_) | DialError::NoRoute(_)
            ),
            Self::ProxyTls { fault, .. } => *fault == ProxyTlsFault::Transport,
            Self::ProxyTlsSetup(_)
            | Self::Invalid(_)
            | Self::InvalidConnect(_)
            | Self::InvalidLimit(_)
            | Self::Unsupported(_)
            | Self::InvalidEnvironment(_)
            | Self::InvalidSystemSettings(_)
            | Self::SettingsProgram { .. }
            | Self::KdeSettings(_)
            | Self::SystemRead(_)
            | Self::WinHttpSettings(_)
            | Self::OriginTls(_)
            | Self::OriginTlsSetup(_)
            | Self::LoginProvider(_)
            | Self::AuthenticationRequired
            | Self::Entropy(_)
            | Self::AuthenticationRejected
            | Self::LoginCapacity
            | Self::Refused { .. }
            | Self::Socks(_)
            | Self::Protocol(_)
            | Self::Misuse(_)
            | Self::Internal(_)
            | Self::Script(_)
            | Self::NativePac(_)
            | Self::PacLookup { .. }
            | Self::MissingEngine => false,
        }
    }
}

/// Whom a dial was for. Through a proxy that is the origin only for a SOCKS proxy
/// that leaves the lookup of its name to this host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DialTarget {
    Origin,
    Proxy,
}

/// Why TLS to a proxy failed, by where the failure came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyTlsFault {
    /// The proxy could not be authenticated. Never falls through.
    Certificate,
    /// The socket under TLS failed or closed: the path to the proxy does
    /// not work, as when dialling it fails.
    Transport,
    /// Anything else: what the proxy sent, or the handshake machinery on
    /// this side. Never falls through.
    Handshake,
}

/// How the PAC script was selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PacDiscovery {
    Named,
    Inline,
    Wpad,
}

/// The stage and redacted reason for a PAC failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PacFailureCause {
    Unreachable,
    /// Discovery could not find out where to look.
    Discovery(WpadFailure),
    Fetch(PacFetchFailure),
    Evaluate(ScriptFailure),
    Native(NativePacFailure),
}

impl fmt::Display for PacFailureCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable => f.write_str("the script cannot be reached"),
            Self::Discovery(why) => write!(f, "discovery: {why}"),
            Self::Fetch(why) => write!(f, "fetch: {why}"),
            Self::Evaluate(why) => write!(f, "evaluation: {why}"),
            Self::Native(why) => why.fmt(f),
        }
    }
}

impl std::error::Error for PacFailureCause {}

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

reasons! {
    /// What could not be used.
    InvalidInput {
        ProxyPort => "proxy port",
        ProxyHost => "proxy host",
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
        /// The request URI a Digest answer covers cannot go in a header.
        RequestUri => "request URI",
        EmptyRouteList => "empty route list",
        DuplicateProxyAuthorization => "duplicate proxy authorization",
        TotalLimit => "proxy total limit",
        LoginLimit => "proxy login limit",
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
    Ipv6ThroughSocks4,
    /// A `LoginProvider` was asked for a scheme it does not offer.
    ProviderScheme,
    NtlmWithoutUnicode,
    /// `AcquireCredentialsHandleW` failed with this `SECURITY_STATUS`.
    NoWindowsIdentity(i32),
}
impl fmt::Display for UnsupportedFeature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socks4Password => f.write_str("a password for a SOCKS 4 proxy"),
            Self::SocksPath => f.write_str("a SOCKS proxy with a path"),
            Self::Ipv6ThroughSocks4 => f.write_str("an IPv6 target through SOCKS 4"),
            Self::ProviderScheme => f.write_str("a login scheme the provider does not offer"),
            Self::NtlmWithoutUnicode => f.write_str("an NTLM proxy without Unicode"),
            Self::NoWindowsIdentity(status) => {
                write!(f, "no Windows identity for this login (status {status:#x})")
            }
        }
    }
}

/// What the proxy sent that breaks its protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProxyViolation {
    /// The replies went over the handshake's total byte budget, whatever the
    /// protocol.
    ReplyTooLong,
    Http(HttpViolation),
    HttpResponse(PeerError),
    Socks(SocksViolation),
    Ntlm(NtlmViolation),
}
impl fmt::Display for ProxyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReplyTooLong => f.write_str("reply too long"),
            Self::HttpResponse(why) => why.fmt(f),
            Self::Http(why) => why.fmt(f),
            Self::Socks(why) => why.fmt(f),
            Self::Ntlm(why) => why.fmt(f),
        }
    }
}

reasons! {
    /// An HTTP proxy's reply to CONNECT, or its login exchange.
    HttpViolation {
        TooManyLoginRequests => "login took too many requests",
        ClosedDuringLogin => "connection closed during the login",
        LoginToken => "login token",
    }
}

reasons! {
    SocksViolation {
        NotAReply => "not a SOCKS reply",
        UnofferedLogin => "a SOCKS login that was not offered",
        AddressType => "SOCKS address type",
    }
}

reasons! {
    NtlmViolation {
        Challenge => "NTLM challenge",
        TargetInfo => "NTLM target info",
        Timestamp => "NTLM timestamp",
        AvPairLength => "NTLM AV pair length",
    }
}

reasons! {
    /// How a caller drove a `Handshake` against its contract.
    Misuse {
        BytesBeforeRequest => "bytes before a request",
        OutOfOrder => "handshake driven out of order",
    }
}

reasons! {
    /// Handshake states that should be impossible.
    Invariant {
        HttpEvent => "unexpected HTTP client event",
        HttpInput => "HTTP client did not accept the requested input",
    }
}

reasons! {
    /// Why the PAC script engine gave no usable answer.
    ScriptFailure {
        TooLong => "the script is too long",
        /// The lookup's time was spent before the script was asked.
        BudgetSpent => "no time was left to ask the script",
        /// An earlier question hung this script; it is set aside for a while.
        Quarantined => "the script is set aside after hanging",
        /// The script did not answer in time, and is now set aside.
        NoAnswer => "the script takes too long",
        Stopped => "the script stopped",
        LoadTimeout => "the script takes too long to load",
        WorkerCapacity => "script worker capacity exhausted",
        WorkerStart => "the thread for the script could not be started",
        /// The script went over a limit of the engine or its functions while it
        /// was loaded, or this host could not do what a function was asked for,
        /// such as looking up a name in time. Whether it works is not known.
        Limit => "a limit was reached while the script was loaded",
        Engine => "the script engine failed",
        DoesNotLoad => "the script does not load",
        Threw => "the script failed",
        NotText => "the script did not answer with text",
        CacheCapacity => "script cache capacity exhausted",
        /// The answer names nothing usable. Also returned by `parse_pac_result`.
        UnusableAnswer => "no usable proxy in the answer",
    }
}

reasons! {
    /// Why discovery could not find out where this network has its PAC script.
    WpadFailure {
        Deadline => "the DHCP lease was not read in time",
        Lease => "the DHCP lease cannot be read",
        Domain => "the domain of this host cannot be read",
    }
}

reasons! {
    /// Why a PAC script could not be fetched.
    PacFetchFailure {
        Deadline => "the fetch deadline expired",
        Location => "script location",
        FileUnreadable => "the script file cannot be read",
        TooLong => "the script is too long",
        Redirect => "the script redirect could not be followed",
        Failed => "the script cannot be fetched",
        Refused => "the script server refused",
    }
}

/// Why the system PAC engine failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NativePacFailure {
    /// WinHTTP reported this error code.
    WinHttp(u32),
    WinHttpStart,
    /// The wait for WinHTTP's callback ran out of time.
    WinHttpWait,
    WinHttpCallbackLost,
    NoSystemSettings,
    /// CFNetwork did not start, or gave neither an answer nor an error.
    NoCfNetworkAnswer,
    /// CFNetwork reported this error. Some of its codes do not say whether the
    /// script could not be loaded or failed when it ran.
    CfNetwork {
        domain: NativeErrorDomain,
        code: isize,
    },
    /// The wait for CFNetwork's answer ran out of time.
    CfNetworkWait,
    ScriptLocation,
    CfNetworkPanicked,
}

/// Whose error code CFNetwork reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NativeErrorDomain {
    /// `NSURLErrorDomain`.
    Url,
    /// `kCFErrorDomainCFNetwork`.
    CfNetwork,
    /// Any other. The code means nothing without its name.
    Other,
}
impl fmt::Display for NativePacFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WinHttp(code) => write!(f, "WinHTTP could not run the script (code {code})"),
            Self::WinHttpStart => f.write_str("WinHTTP did not start"),
            Self::WinHttpWait => f.write_str("WinHTTP evaluation timed out"),
            Self::WinHttpCallbackLost => f.write_str("WinHTTP evaluation callback disconnected"),
            Self::NoSystemSettings => f.write_str("no system proxy settings"),
            Self::NoCfNetworkAnswer => f.write_str("no answer from CFNetwork"),
            Self::CfNetwork { domain, code } => write!(
                f,
                "CFNetwork could not run the script ({domain:?} error {code})"
            ),
            Self::CfNetworkWait => f.write_str("CFNetwork evaluation timed out"),
            Self::ScriptLocation => f.write_str("script location"),
            Self::CfNetworkPanicked => f.write_str("CFNetwork evaluation thread panicked"),
        }
    }
}

/// A program of the system that knows its proxy settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SettingsHelper {
    Gsettings,
    Nmcli,
    Scutil,
    #[cfg(test)]
    #[doc(hidden)]
    Test(&'static str),
}
impl SettingsHelper {
    /// The program that is run.
    #[cfg(any(unix, all(feature = "pac", any(test, not(windows)))))]
    pub(crate) fn command(self) -> &'static str {
        match self {
            Self::Gsettings => "gsettings",
            Self::Nmcli => "nmcli",
            Self::Scutil => "/usr/sbin/scutil",
            #[cfg(test)]
            Self::Test(program) => program,
        }
    }
}
impl fmt::Display for SettingsHelper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Gsettings => "gsettings",
            Self::Nmcli => "nmcli",
            Self::Scutil => "scutil",
            #[cfg(test)]
            Self::Test(program) => program,
        })
    }
}

/// Why a system proxy helper did not provide settings.
#[non_exhaustive]
pub enum SettingsProgramFailure {
    Spawn(io::Error),
    MissingOutput,
    ReaderCapacity,
    ReadOutput,
    Wait,
    Deadline,
    OutputLimit,
    InvalidUtf8,
    /// It ended with this exit code, or by a signal if there is none.
    Exit(Option<i32>),
    Unavailable,
}

impl fmt::Debug for SettingsProgramFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Spawn(e) => return f.debug_tuple("Spawn").field(&SafeDebug(e)).finish(),
            Self::Exit(code) => return f.debug_tuple("Exit").field(code).finish(),
            Self::MissingOutput => "MissingOutput",
            Self::ReaderCapacity => "ReaderCapacity",
            Self::ReadOutput => "ReadOutput",
            Self::Wait => "Wait",
            Self::Deadline => "Deadline",
            Self::OutputLimit => "OutputLimit",
            Self::InvalidUtf8 => "InvalidUtf8",
            Self::Unavailable => "Unavailable",
        })
    }
}

impl fmt::Display for SettingsProgramFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Spawn(_) => "could not start",
            Self::ReaderCapacity => "settings output reader capacity exhausted",
            Self::MissingOutput => "missing standard output pipe",
            Self::ReadOutput => "could not read output",
            Self::Wait => "could not wait for exit",
            Self::Deadline => "did not finish within the deadline",
            Self::OutputLimit => "output limit exceeded",
            Self::InvalidUtf8 => "output is not UTF-8",
            Self::Exit(Some(code)) => return write!(f, "failed with exit code {code}"),
            Self::Exit(None) => "was ended by a signal",
            Self::Unavailable => "did not return settings",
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
            Self::Dial { target, source } => f
                .debug_struct("Dial")
                .field("target", target)
                .field("source", source)
                .finish(),
            Self::InvalidEnvironment(variable) => one(f, "InvalidEnvironment", variable),
            Self::InvalidSystemSettings(origin) => one(f, "InvalidSystemSettings", origin),
            Self::SettingsProgram { program, cause } => f
                .debug_struct("SettingsProgram")
                .field("program", program)
                .field("cause", cause)
                .finish(),
            Self::KdeSettings(e) => one(f, "KdeSettings", &SafeDebug(e)),
            Self::SystemRead(e) => one(f, "SystemRead", e),
            Self::WinHttpSettings(code) => one(f, "WinHttpSettings", code),
            Self::Io(e) => one(f, "Io", &SafeDebug(e)),
            Self::Timeout => f.write_str("Timeout"),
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
            Self::AuthenticationRejected => f.write_str("AuthenticationRejected"),
            Self::LoginProvider(_) => f.write_str("LoginProvider(..)"),
            Self::LoginCapacity => f.write_str("LoginCapacity"),
            Self::Refused { status } => f.debug_struct("Refused").field("status", status).finish(),
            Self::Socks(code) => one(f, "Socks", code),
            Self::Protocol(what) => one(f, "Protocol", what),
            Self::Misuse(what) => one(f, "Misuse", what),
            Self::Internal(what) => one(f, "Internal", what),
            Self::Closed => f.write_str("Closed"),
            Self::Script(what) => one(f, "Script", what),
            Self::NativePac(what) => one(f, "NativePac", what),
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
            Self::SystemRead(error) => error.fmt(f),
            Self::KdeSettings(_) => f.write_str("could not read kioslaverc"),
            Self::WinHttpSettings(code) => write!(
                f,
                "WinHttpGetIEProxyConfigForCurrentUser failed with code {code}"
            ),
            Self::InvalidSystemSettings(origin) => {
                write!(f, "invalid system proxy settings ({origin:?})")
            }
            Self::InvalidLimit(why) => why.fmt(f),
            Self::InvalidConnect(why) => write!(f, "invalid CONNECT request: {why}"),
            Self::Invalid(what) => write!(f, "invalid {what}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::Dial { target, .. } => f.write_str(match target {
                DialTarget::Origin => "no connection to the origin could be made",
                DialTarget::Proxy => "no connection to the proxy could be made",
            }),
            Self::InvalidEnvironment(variable) => {
                write!(f, "invalid proxy environment variable {variable}")
            }
            Self::Io(_) => f.write_str("connection to the proxy broke"),
            Self::Timeout => f.write_str("connection setup timed out"),
            Self::ProxyTlsSetup(_) => f.write_str("the TLS settings for the proxy cannot be used"),
            Self::ProxyTls { .. } => f.write_str("TLS to the proxy failed"),
            Self::OriginTlsSetup(_) => {
                f.write_str("the TLS settings for the origin cannot be used")
            }
            Self::OriginTls(_) => f.write_str("TLS to the origin failed"),
            Self::LoginProvider(_) => f.write_str("the login provider failed"),
            Self::Entropy(error) => error.fmt(f),
            Self::AuthenticationRequired => f.write_str("the proxy requires authentication"),
            Self::LoginCapacity => f.write_str("proxy login capacity exhausted"),
            Self::AuthenticationRejected => f.write_str("the proxy refused the credentials"),
            Self::Refused { status } => {
                write!(f, "the proxy refused the tunnel with HTTP {status}")
            }
            Self::Socks(code) => write!(f, "the SOCKS proxy refused the tunnel with code {code}"),
            Self::Protocol(what) => write!(f, "proxy protocol error: {what}"),
            Self::Misuse(what) => write!(f, "proxy handshake misuse: {what}"),
            Self::Internal(what) => write!(f, "proxy handshake bug: {what}"),
            Self::Closed => f.write_str("the proxy closed the connection during setup"),
            Self::PacLookup { discovery, cause } => {
                write!(f, "proxy auto-configuration ({discovery:?}): {cause}")
            }
            Self::Script(what) => write!(f, "proxy auto-configuration failed: {what}"),
            Self::NativePac(what) => write!(f, "proxy auto-configuration failed: {what}"),
            Self::MissingEngine => {
                f.write_str("the settings name a PAC script and the pac feature is off")
            }
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidConnect(error) => Some(error),
            Self::InvalidLimit(error) => Some(error),
            Self::Protocol(ProxyViolation::HttpResponse(error)) => Some(error),
            Self::SystemRead(error) => Some(error.as_ref()),
            Self::Entropy(error) => Some(error),
            Self::LoginProvider(error) => Some(&**error),
            Self::PacLookup { cause, .. } => Some(cause),
            Self::SettingsProgram {
                cause: SettingsProgramFailure::Spawn(error),
                ..
            }
            | Self::KdeSettings(error) => Some(error),
            Self::Dial { source, .. } => Some(source),
            Self::Io(e)
            | Self::OriginTls(e)
            | Self::OriginTlsSetup(e)
            | Self::ProxyTlsSetup(e)
            | Self::ProxyTls { source: e, .. } => Some(e),
            Self::SettingsProgram { .. }
            | Self::Invalid(_)
            | Self::Unsupported(_)
            | Self::InvalidEnvironment(_)
            | Self::InvalidSystemSettings(_)
            | Self::WinHttpSettings(_)
            | Self::Timeout
            | Self::AuthenticationRequired
            | Self::AuthenticationRejected
            | Self::LoginCapacity
            | Self::Refused { .. }
            | Self::Socks(_)
            | Self::Protocol(_)
            | Self::Misuse(_)
            | Self::Internal(_)
            | Self::Closed
            | Self::Script(_)
            | Self::NativePac(_)
            | Self::MissingEngine => None,
        }
    }
}
impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        let kind = match &e {
            Error::Dial {
                source: DialError::Expired,
                ..
            } => io::ErrorKind::TimedOut,
            Error::Dial { source, .. } => source.io().map_or(io::ErrorKind::Other, io::Error::kind),
            Error::Io(e) => e.kind(),
            Error::Timeout => io::ErrorKind::TimedOut,
            Error::Closed => io::ErrorKind::UnexpectedEof,
            Error::Invalid(_)
            | Error::InvalidConnect(_)
            | Error::InvalidLimit(_)
            | Error::InvalidEnvironment(_)
            | Error::InvalidSystemSettings(_)
            | Error::Misuse(_) => io::ErrorKind::InvalidInput,
            Error::Unsupported(_) | Error::MissingEngine => io::ErrorKind::Unsupported,
            Error::Protocol(_) => io::ErrorKind::InvalidData,
            Error::AuthenticationRequired | Error::AuthenticationRejected => {
                io::ErrorKind::PermissionDenied
            }
            Error::Refused { .. } | Error::Socks(_) => io::ErrorKind::ConnectionRefused,
            Error::LoginCapacity => io::ErrorKind::QuotaExceeded,
            // The detail is in the wrapped error; io has no kind for these.
            Error::SettingsProgram { .. }
            | Error::KdeSettings(_)
            | Error::SystemRead(_)
            | Error::WinHttpSettings(_)
            | Error::ProxyTls { .. }
            | Error::ProxyTlsSetup(_)
            | Error::OriginTls(_)
            | Error::OriginTlsSetup(_)
            | Error::LoginProvider(_)
            | Error::Entropy(_)
            | Error::Internal(_)
            | Error::Script(_)
            | Error::NativePac(_)
            | Error::PacLookup { .. } => io::ErrorKind::Other,
        };
        io::Error::new(kind, e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reachability_for_route_selection_and_pac_fetches() {
        let broken = || io::Error::from(io::ErrorKind::ConnectionReset);
        for (error, unreachable) in [
            (Error::origin_dial(DialError::Unreachable(broken())), true),
            (Error::proxy_dial(DialError::Unreachable(broken())), true),
            (Error::proxy_dial(DialError::Silent(broken())), true),
            (Error::proxy_dial(DialError::NoRoute(broken())), true),
            (Error::origin_dial(DialError::NoRoute(broken())), true),
            (Error::proxy_dial(DialError::Local(broken())), false),
            (Error::origin_dial(DialError::Local(broken())), false),
            (Error::Io(broken()), true),
            (Error::Timeout, true),
            (Error::Closed, true),
            (
                Error::ProxyTls {
                    source: broken(),
                    fault: ProxyTlsFault::Transport,
                },
                true,
            ),
            (
                Error::ProxyTls {
                    source: broken(),
                    fault: ProxyTlsFault::Certificate,
                },
                false,
            ),
            (
                Error::ProxyTls {
                    source: broken(),
                    fault: ProxyTlsFault::Handshake,
                },
                false,
            ),
            (Error::ProxyTlsSetup(broken()), false),
            (Error::OriginTls(broken()), false),
            (Error::OriginTlsSetup(broken()), false),
            (Error::LoginProvider(Error::Io(broken()).into()), false),
            (Error::AuthenticationRequired, false),
            (Error::AuthenticationRejected, false),
            (
                Error::Refused {
                    status: straumr_http_core::status::BAD_GATEWAY,
                },
                false,
            ),
            (Error::Socks(3), false),
            (Error::Protocol(ProxyViolation::ReplyTooLong), false),
            (Error::InvalidConnect(UsageError::ReservedHeader), false),
            (Error::InvalidEnvironment(crate::ProxyVariable::Http), false),
        ] {
            assert_eq!(error.unreachable(), unreachable, "{error:?}");
        }
    }

    /// What a factory, a resolver or a provider says is for whoever asks.
    #[test]
    fn foreign_text_is_in_no_debug_and_no_display() {
        const MARKER: &str = "hunter2";
        let foreign = || io::Error::other(MARKER);
        for error in [
            Error::ProxyTlsSetup(foreign()),
            Error::OriginTlsSetup(foreign()),
            Error::OriginTls(foreign()),
            Error::ProxyTls {
                source: foreign(),
                fault: ProxyTlsFault::Handshake,
            },
            Error::Io(foreign()),
            Error::proxy_dial(DialError::Local(foreign())),
            Error::LoginProvider(foreign().into()),
            Error::SystemRead(std::sync::Arc::new(Error::SettingsProgram {
                program: SettingsHelper::Nmcli,
                cause: SettingsProgramFailure::Spawn(foreign()),
            })),
        ] {
            let shown = format!("{error:?} {error:#?} {error}");
            assert!(!shown.contains(MARKER), "{shown}");
            assert!(std::error::Error::source(&error).is_some());
            let wrapped = io::Error::from(error);
            assert!(!format!("{wrapped:?}").contains(MARKER));
        }
        let known = Error::OriginTls(io::Error::other(straumr_tls::tls::Error::BadRecordMac));
        assert_eq!(
            known.tls(),
            Some((TlsPeer::Origin, &straumr_tls::tls::Error::BadRecordMac))
        );
        assert!(format!("{known:?}").contains("BadRecordMac"));
        let unowned = Error::Io(io::Error::other(straumr_tls::tls::Error::BadRecordMac));
        assert_eq!(unowned.tls(), None);
    }
}
