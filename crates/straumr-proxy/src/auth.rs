//! Proxy login decisions and connection-bound login providers.
use crate::{Proxy, Result, digest::Session, host::HostPattern};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::sync::Arc;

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

/// Which proxies may be logged in to with a system identity. Empty by
/// default: a token for the user's own account goes only where it is told to.
#[derive(Debug, Clone, Default)]
pub struct LoginPolicy {
    hosts: Vec<HostPattern>,
    plain: bool,
}
impl LoginPolicy {
    /// Host names, or `*.suffix` for every host below a domain.
    pub fn new<S: AsRef<str>>(hosts: impl IntoIterator<Item = S>) -> Self {
        Self {
            hosts: hosts
                .into_iter()
                .map(|h| {
                    let name = h.as_ref().trim_end_matches('.').to_ascii_lowercase();
                    match name.strip_prefix("*.") {
                        Some(suffix) => HostPattern::Domain {
                            name: suffix.into(),
                            apex: false,
                        },
                        None => HostPattern::Exact(name),
                    }
                })
                .collect(),
            plain: false,
        }
    }
    /// Also log in over plain HTTP, where the exchange can be relayed. An
    /// `https` proxy and a loopback address need no permission.
    pub fn allow_plain_http(mut self) -> Self {
        self.plain = true;
        self
    }
    pub fn allows(&self, proxy: &Proxy) -> bool {
        let host = proxy.host();
        let host = host.trim_end_matches('.');
        // A wildcard grants access to subdomains only. List the apex separately.
        let listed = self.hosts.iter().any(|pattern| pattern.matches(host));
        listed
            && (self.plain
                || proxy.scheme == crate::Scheme::Https
                // Password disclosure requires a literal loopback address.
                || crate::proxy::ip(&proxy.host).is_some_and(|a| a.is_loopback()))
    }
}

/// What one complete HTTP reply says about the credentials on the request.
pub(crate) enum LoginVerdict {
    Accepted,
    Refused,
    Retry(Arc<Session>),
    Unknown,
}

impl LoginVerdict {
    pub fn judge<'a, I: Iterator<Item = &'a [u8]>>(
        status: u16,
        sent: bool,
        previous: Option<&Session>,
        fields: impl Fn() -> I,
    ) -> Self {
        match status {
            200..=299 if sent => {
                if let Some(session) = previous {
                    session.prove();
                }
                Self::Accepted
            }
            407 => {
                if let Some((mut next, stale)) = Session::pick(fields()) {
                    if let Some(last) = previous {
                        if !last.proven() && (!stale || last.renewed) {
                            return Self::Refused;
                        }
                        next.renewed = true;
                    } else if sent && fields().any(crate::digest::offers_basic) {
                        // Basic failed at a proxy that accepts Basic. Switching
                        // schemes would send a rejected password again.
                        return Self::Refused;
                    }
                    Self::Retry(Arc::new(next))
                } else if sent {
                    Self::Refused
                } else {
                    Self::Unknown
                }
            }
            _ => Self::Unknown,
        }
    }
}

pub(crate) fn windows_account(user: &str) -> (&str, &str) {
    // A UPN is passed intact with an empty domain.
    user.split_once('\\').unwrap_or(("", user))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy_is_closed_by_default() {
        let allows = |policy: &LoginPolicy, url| policy.allows(&Proxy::parse(url).unwrap());
        assert!(!allows(&LoginPolicy::default(), "https://p.corp"));
        let policy = LoginPolicy::new(["P.corp.", "*.edge.corp", "127.0.0.1", "localhost"]);
        for (url, expected) in [
            ("https://p.corp", true),
            ("http://p.corp", false),
            ("https://x.edge.corp", true),
            ("https://edge.corp", false),
            ("https://xedge.corp", false),
            ("http://127.0.0.1:1", true),
            ("http://localhost:1", false),
        ] {
            assert_eq!(allows(&policy, url), expected, "{url}");
        }
        assert!(allows(&policy.allow_plain_http(), "http://p.corp"));
    }
}
