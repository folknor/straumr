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
    /// Name resolution or the TCP connection failed, before anything was sent.
    Dial(io::Error),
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
    /// The proxy refused the credentials. Also returned without dialling
    /// while the refusal is remembered. See `ProxyConnector::clear_refusals`.
    AuthenticationRejected,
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
    /// The settings name a PAC script and this build cannot run one.
    MissingEngine,
}
pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(what) => write!(f, "invalid {what}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::Dial(_) => f.write_str("connection failed"),
            Self::Io(_) => f.write_str("connection to the proxy broke"),
            Self::Timeout => f.write_str("connection setup timed out"),
            Self::ProxyTls { .. } => f.write_str("TLS to the proxy failed"),
            Self::OriginTls(_) => f.write_str("TLS to the origin failed"),
            Self::AuthenticationRequired => f.write_str("the proxy requires authentication"),
            Self::AuthenticationRejected => f.write_str("the proxy refused the credentials"),
            Self::Refused { status } => {
                write!(f, "the proxy refused the tunnel with HTTP {status}")
            }
            Self::Socks(code) => write!(f, "the SOCKS proxy refused the tunnel with code {code}"),
            Self::Protocol(what) => write!(f, "proxy protocol error: {what}"),
            Self::Closed => f.write_str("the proxy closed the connection during setup"),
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
            Self::Dial(e) | Self::Io(e) | Self::OriginTls(e) | Self::ProxyTls { source: e, .. } => {
                Some(e)
            }
            _ => None,
        }
    }
}
impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        let kind = match &e {
            Error::Dial(e) | Error::Io(e) => e.kind(),
            Error::Timeout => io::ErrorKind::TimedOut,
            Error::Closed => io::ErrorKind::UnexpectedEof,
            Error::Invalid(_) => io::ErrorKind::InvalidInput,
            Error::Protocol(_) => io::ErrorKind::InvalidData,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, e)
    }
}
