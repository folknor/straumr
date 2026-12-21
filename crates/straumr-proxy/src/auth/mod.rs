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

use crate::{Proxy, Result};
use std::sync::Arc;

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
/// The client side of one login. It proves the user to the proxy. What proves
/// the proxy is TLS: a tunnel opens on a 2xx whether or not the proxy sent a
/// last token, since many leave it out.
pub trait Exchange: Send {
    /// Take the proxy's token, or none at the start, and return what to send.
    /// An error for the token that comes with a 2xx keeps the tunnel shut.
    fn step(&mut self, token: Option<&[u8]>) -> Result<Option<Vec<u8>>>;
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
    fn start(&self, scheme: LoginScheme, proxy: &Proxy) -> Result<Box<dyn Exchange>>;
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
