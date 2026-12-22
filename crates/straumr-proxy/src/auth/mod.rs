//! Authentication schemes and the progression of one CONNECT login.
mod attempt;
mod basic;
mod challenge;
mod credentials;
mod digest;
mod ntlm;
mod policy;
#[cfg(windows)]
mod sspi;
mod verdict;

use crate::{InvalidInput, Proxy, ProxyViolation, UnsupportedFeature};
use std::{fmt, sync::Arc};

pub(crate) use attempt::Attempt;
use base64::{Engine, engine::general_purpose::STANDARD};
pub(crate) use challenge::Challenges;
pub(crate) use credentials::ConfiguredLogins;
pub use credentials::Credentials;
pub(crate) use digest::Session;
pub use ntlm::Ntlm;
pub use policy::LoginPolicy;
#[cfg(windows)]
pub use sspi::Sspi;
pub(crate) use verdict::{LoginVerdict, Sent};

/// A scheme whose token exchange is bound to the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginScheme {
    Negotiate,
    Ntlm,
}
impl LoginScheme {
    pub fn name(self) -> &'static str {
        match self {
            Self::Negotiate => "Negotiate",
            Self::Ntlm => "NTLM",
        }
    }
    pub(crate) fn header(self, token: &[u8]) -> Vec<u8> {
        format!("{} {}", self.name(), STANDARD.encode(token)).into_bytes()
    }
}
/// Why a [`LoginProvider`] has no answer for a proxy.
///
/// All but the last are statements about this very login. An error of anything
/// else is [`Other`](Self::Other). A provider can use a connection of its own, and
/// what that one says of a proxy is not about this one, so `?` makes that of an
/// error of this crate.
#[non_exhaustive]
pub enum LoginError {
    /// There is no login for this proxy.
    AuthenticationRequired,
    /// The proxy refused this login.
    AuthenticationRejected,
    /// The credentials cannot be used.
    Invalid(InvalidInput),
    Unsupported(UnsupportedFeature),
    /// What the proxy sent breaks the rules of the scheme.
    Protocol(ProxyViolation),
    Entropy(straumr_tls::rng::RngError),
    Other(Box<dyn std::error::Error + Send + Sync>),
}
impl fmt::Debug for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthenticationRequired => f.write_str("AuthenticationRequired"),
            Self::AuthenticationRejected => f.write_str("AuthenticationRejected"),
            Self::Invalid(what) => f.debug_tuple("Invalid").field(what).finish(),
            Self::Unsupported(what) => f.debug_tuple("Unsupported").field(what).finish(),
            Self::Protocol(what) => f.debug_tuple("Protocol").field(what).finish(),
            Self::Entropy(e) => f.debug_tuple("Entropy").field(e).finish(),
            Self::Other(_) => f.write_str("Other(..)"),
        }
    }
}
impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthenticationRequired => f.write_str("there is no login for the proxy"),
            Self::AuthenticationRejected => f.write_str("the proxy refused the login"),
            Self::Invalid(what) => write!(f, "invalid {what}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::Protocol(what) => write!(f, "proxy protocol error: {what}"),
            Self::Entropy(_) => f.write_str("no random numbers for the login"),
            Self::Other(_) => f.write_str("the login provider failed"),
        }
    }
}
impl std::error::Error for LoginError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Entropy(error) => Some(error),
            Self::Other(error) => Some(&**error),
            _ => None,
        }
    }
}
impl LoginError {
    /// A failure that says nothing about this login.
    pub fn other(cause: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Other(cause.into())
    }
}
impl From<crate::Error> for LoginError {
    fn from(error: crate::Error) -> Self {
        Self::other(error)
    }
}
impl From<std::io::Error> for LoginError {
    fn from(error: std::io::Error) -> Self {
        Self::other(error)
    }
}
/// As the failure of the connection that the provider was asked for.
impl From<LoginError> for crate::Error {
    fn from(error: LoginError) -> Self {
        match error {
            LoginError::AuthenticationRequired => Self::AuthenticationRequired,
            LoginError::AuthenticationRejected => Self::AuthenticationRejected,
            LoginError::Invalid(what) => Self::Invalid(what),
            LoginError::Unsupported(what) => Self::Unsupported(what),
            LoginError::Protocol(what) => Self::Protocol(what),
            LoginError::Entropy(error) => Self::Entropy(error),
            LoginError::Other(error) => Self::LoginProvider(error),
        }
    }
}

/// The client side of one login. It proves the user to the proxy. What proves
/// the proxy is TLS: a tunnel opens on a 2xx whether or not the proxy sent a
/// last token, since many leave it out.
pub trait Exchange: Send {
    /// Take the proxy's token, or none at the start, and return what to send.
    /// An error for the token that comes with a 2xx keeps the tunnel shut.
    fn step(&mut self, token: Option<&[u8]>) -> Result<Option<Vec<u8>>, LoginError>;
}
/// Where Negotiate and NTLM tokens come from. On Windows `Sspi` asks the
/// operating system. `Ntlm` computes NTLMv2 everywhere. An application can
/// plug in its own.
pub trait LoginProvider: Send + Sync {
    /// Whether to log in to this proxy at all. Digest or Basic is then sent
    /// only when the proxy offers none of `schemes`.
    fn wants(&self, proxy: &Proxy) -> bool;
    /// What `start` can do, best first.
    fn schemes(&self) -> &[LoginScheme] {
        &[LoginScheme::Negotiate, LoginScheme::Ntlm]
    }
    fn start(&self, scheme: LoginScheme, proxy: &Proxy) -> Result<Box<dyn Exchange>, LoginError>;
}

pub(crate) fn provider_for(
    proxy: &Proxy,
    provider: Option<Arc<dyn LoginProvider>>,
) -> Option<Arc<dyn LoginProvider>> {
    // SOCKS chooses its own wire login. Keep this guard before wants()
    // so a system-identity provider never evaluates a SOCKS endpoint.
    if proxy.scheme.is_socks() {
        return None;
    }
    provider.filter(|p| p.wants(proxy))
}

pub(crate) fn windows_account(user: &str) -> (&str, &str) {
    // A UPN is passed intact with an empty domain.
    user.split_once('\\').unwrap_or(("", user))
}
