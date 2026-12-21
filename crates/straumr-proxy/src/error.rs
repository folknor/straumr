use std::{fmt, io};

/// Why a lookup or a connection failed. A message never quotes a URL, a
/// credential, a script or anything a proxy sent. A source is the error of
/// the layer below, including whatever a custom `TlsPolicy` puts in its own.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A setting, a target or a credential that cannot be used.
    Invalid(&'static str),
    Unsupported(&'static str),
    /// Resolving or reaching the origin failed before sending a request.
    OriginDial(io::Error),
    /// Resolving or reaching the configured proxy failed.
    ProxyDial(io::Error),
    /// A named environment setting could not be read as a proxy.
    InvalidEnvironment(ProxyVariable),
    /// A system settings source supplied an unusable proxy setting.
    InvalidSystemSettings(crate::Origin),
    /// A system settings helper failed to provide readable settings.
    SettingsProgram {
        program: &'static str,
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
    /// TLS to an `https://` proxy failed. `certificate` means the proxy could
    /// not be authenticated, which never falls through to another route.
    ProxyTls {
        source: io::Error,
        certificate: bool,
    },
    /// TLS to the origin failed, over a tunnel or a direct connection.
    OriginTls(io::Error),
    /// The proxy wants a login and none is configured that it accepts.
    AuthenticationRequired,
    /// Could not obtain entropy for proxy authentication.
    Entropy(straumr_tls::rng::RngError),
    /// The proxy refused the credentials. Also returned without dialling
    /// while the refusal is remembered. See `ProxyConnector::clear_refusals`.
    AuthenticationRejected,
    /// All tracked proxy login slots are occupied.
    LoginCapacity,
    /// CONNECT was answered with this status.
    Refused {
        status: u16,
    },
    /// The reply code of a SOCKS proxy that did not connect.
    Socks(u8),
    /// The proxy broke its protocol or went over a limit.
    Protocol(&'static str),
    /// The proxy closed the connection during the handshake.
    Closed,
    /// A PAC script could not be loaded, failed, or named nothing usable.
    Pac(&'static str),
    /// A PAC lookup failed, with its discovery source and redacted cause.
    PacLookup {
        discovery: PacDiscovery,
        cause: PacFailureCause,
    },
    /// The settings name a PAC script and this build cannot run one.
    MissingEngine,
}
impl Error {
    /// Whether the connection failed without a definitive peer or local error.
    pub(crate) fn unreachable(&self) -> bool {
        match self {
            Self::OriginDial(_)
            | Self::ProxyDial(_)
            | Self::Timeout
            | Self::Closed
            | Self::Io(_) => true,
            Self::ProxyTls { certificate, .. } => !certificate,
            Self::Invalid(_)
            | Self::Unsupported(_)
            | Self::InvalidEnvironment(_)
            | Self::InvalidSystemSettings(_)
            | Self::SettingsProgram { .. }
            | Self::KdeSettings(_)
            | Self::SystemRead(_)
            | Self::WinHttpSettings(_)
            | Self::OriginTls(_)
            | Self::AuthenticationRequired
            | Self::Entropy(_)
            | Self::AuthenticationRejected
            | Self::LoginCapacity
            | Self::Refused { .. }
            | Self::Socks(_)
            | Self::Protocol(_)
            | Self::Pac(_)
            | Self::PacLookup { .. }
            | Self::MissingEngine => false,
        }
    }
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
    Fetch(&'static str),
    Evaluate(&'static str),
    Native(&'static str),
}

impl fmt::Display for PacFailureCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable => f.write_str("the script cannot be reached"),
            Self::Fetch(message) => write!(f, "fetch: {message}"),
            Self::Evaluate(message) => write!(f, "evaluation: {message}"),
            Self::Native(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for PacFailureCause {}

/// Why a system proxy helper did not provide settings.
#[derive(Debug)]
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
    Unavailable,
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
            Self::Unavailable => "did not return settings",
        })
    }
}

/// Environment variable used to select a proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProxyVariable {
    Http,
    Https,
    All,
}

impl fmt::Display for ProxyVariable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Http => "HTTP_PROXY",
            Self::Https => "HTTPS_PROXY",
            Self::All => "ALL_PROXY",
        })
    }
}

pub type Result<T> = std::result::Result<T, Error>;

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
            Self::Invalid(what) => write!(f, "invalid {what}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::OriginDial(_) => f.write_str("connection to the origin failed"),
            Self::ProxyDial(_) => f.write_str("connection to the proxy failed"),
            Self::InvalidEnvironment(variable) => {
                write!(f, "invalid proxy environment variable {variable}")
            }
            Self::Io(_) => f.write_str("connection to the proxy broke"),
            Self::Timeout => f.write_str("connection setup timed out"),
            Self::ProxyTls { .. } => f.write_str("TLS to the proxy failed"),
            Self::OriginTls(_) => f.write_str("TLS to the origin failed"),
            Self::Entropy(error) => error.fmt(f),
            Self::AuthenticationRequired => f.write_str("the proxy requires authentication"),
            Self::LoginCapacity => f.write_str("proxy login capacity exhausted"),
            Self::AuthenticationRejected => f.write_str("the proxy refused the credentials"),
            Self::Refused { status } => {
                write!(f, "the proxy refused the tunnel with HTTP {status}")
            }
            Self::Socks(code) => write!(f, "the SOCKS proxy refused the tunnel with code {code}"),
            Self::Protocol(what) => write!(f, "proxy protocol error: {what}"),
            Self::Closed => f.write_str("the proxy closed the connection during setup"),
            Self::PacLookup { discovery, cause } => {
                write!(f, "proxy auto-configuration ({discovery:?}): {cause}")
            }
            Self::Pac(what) => write!(f, "proxy auto-configuration failed: {what}"),
            Self::MissingEngine => {
                f.write_str("the settings name a PAC script and the pac feature is off")
            }
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SystemRead(error) => Some(error.as_ref()),
            Self::Entropy(error) => Some(error),
            Self::PacLookup { cause, .. } => Some(cause),
            Self::SettingsProgram {
                cause: SettingsProgramFailure::Spawn(error),
                ..
            }
            | Self::KdeSettings(error) => Some(error),
            Self::OriginDial(e)
            | Self::ProxyDial(e)
            | Self::Io(e)
            | Self::OriginTls(e)
            | Self::ProxyTls { source: e, .. } => Some(e),
            _ => None,
        }
    }
}
impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        let kind = match &e {
            Error::OriginDial(e) | Error::ProxyDial(e) | Error::Io(e) => e.kind(),
            Error::Timeout => io::ErrorKind::TimedOut,
            Error::Closed => io::ErrorKind::UnexpectedEof,
            Error::Invalid(_) | Error::InvalidEnvironment(_) | Error::InvalidSystemSettings(_) => {
                io::ErrorKind::InvalidInput
            }
            Error::Protocol(_) => io::ErrorKind::InvalidData,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, e)
    }
}
