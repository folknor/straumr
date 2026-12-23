use crate::{
    Proxy,
    host::{HostPattern, Loopback, loopback},
};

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
        if proxy.scheme.is_socks() {
            return false;
        }
        let host = proxy.host();
        let host = host.as_str();
        // A wildcard grants access to subdomains only. List the apex separately.
        let listed = self.hosts.iter().any(|pattern| pattern.matches(host));
        listed
            && (self.plain
                || proxy.scheme == crate::Scheme::Https
                // Password disclosure requires a literal loopback address.
                || matches!(loopback(&proxy.host), Some(Loopback::Literal(_))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy_is_closed_by_default() {
        let allows = |policy: &LoginPolicy, url| policy.allows(&Proxy::parse(url).unwrap());
        assert!(!allows(&LoginPolicy::default(), "https://p.corp"));
        let policy = LoginPolicy::new([
            "P.corp.",
            "*.edge.corp",
            "127.0.0.1",
            "localhost",
            "*.localhost",
            "::ffff:127.0.0.1",
        ]);
        for (url, expected) in [
            ("https://p.corp", true),
            ("http://p.corp", false),
            ("https://x.edge.corp", true),
            ("https://edge.corp", false),
            ("https://xedge.corp", false),
            ("http://127.0.0.1:1", true),
            ("socks5://127.0.0.1:1", false),
            ("http://localhost:1", false),
            ("http://name.localhost.:1", false),
            ("http://[::ffff:127.0.0.1]:1", true),
        ] {
            assert_eq!(allows(&policy, url), expected, "{url}");
        }
        assert!(allows(&policy.allow_plain_http(), "http://p.corp"));
    }
}
