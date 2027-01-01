use crate::host::Loopback;
use crate::matching::HostPattern;
use crate::proxy::Proxy;

/// A login policy entry is neither a host nor a wildcard domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidLoginHost;
impl std::fmt::Display for InvalidLoginHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid host in a proxy login policy")
    }
}
impl std::error::Error for InvalidLoginHost
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidLoginHost {}

/// Which proxies may be logged in to with a system identity. Empty by
/// default: a token for the user's own account goes only where it is told to.
#[derive(Clone, Default)]
pub struct LoginPolicy {
    hosts: Vec<HostPattern>,
    plain: bool,
}
impl std::fmt::Debug for LoginPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginPolicy")
            .field("hosts", &self.hosts.len())
            .field("plain", &self.plain)
            .finish()
    }
}

impl LoginPolicy {
    /// Hosts, or `*.suffix` for every host below a domain. A host is a name or an
    /// address, with no port, and is read as that of a proxy's URL is: `B\u{fc}cher.example`,
    /// `[::1]` and `127.1` mean what they mean there.
    ///
    /// # Errors
    ///
    /// [`InvalidLoginHost`] if an entry is neither. It could never match, and a
    /// proxy that is not listed can be sent the password as Basic instead.
    pub fn new<S: AsRef<str>>(
        hosts: impl IntoIterator<Item = S>,
    ) -> Result<Self, InvalidLoginHost> {
        let pattern = |entry: S| {
            let entry = entry.as_ref();
            // A wildcard grants access to subdomains only. List the apex separately.
            let pattern = match entry.strip_prefix("*.") {
                Some(suffix) => HostPattern::below(suffix, false),
                None => HostPattern::exact(entry),
            };
            pattern.ok_or(InvalidLoginHost)
        };
        Ok(Self {
            hosts: hosts.into_iter().map(pattern).collect::<Result<_, _>>()?,
            plain: false,
        })
    }
    /// Also log in over plain HTTP, where the exchange can be relayed. An
    /// `https` proxy and a loopback address need no permission.
    pub fn allow_plain_http(mut self) -> Self {
        self.plain = true;
        self
    }
    pub fn allows(&self, proxy: &Proxy) -> bool {
        if proxy.scheme().is_socks() {
            return false;
        }
        let host = &proxy.address().host;
        let listed = self.hosts.iter().any(|entry| entry.matches(host));
        listed
            && (self.plain
                || proxy.scheme().secure()
                // Password disclosure requires a literal loopback address.
                || matches!(host.loopback(), Some(Loopback::Literal(_))))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn endpoint_debug_is_private() {
        let marker = "private.example";
        let p = Proxy::parse("https://private.example:29491").unwrap();
        let target = crate::target::Target::new("https", marker, 29491).unwrap();
        let policy = LoginPolicy::new([marker, "*.private.example"]).unwrap();
        let address = p.address().clone();
        let route = crate::proxy::Route::Proxy(p);
        let shown = format!(
            "{policy:?}{policy:#?}{target:?}{target:#?}{address:?}{address:#?}{route:?}{route:#?}"
        );
        assert!(!shown.contains(marker) && !shown.contains("29491"));
        assert_eq!(address.host(), marker);
    }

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
        ])
        .unwrap();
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

    /// Whichever way a host is written, it is the one that the proxy's URL names.
    #[test]
    fn an_entry_is_read_as_the_host_of_a_proxy_is() {
        for (entry, url) in [
            ("b\u{fc}cher.corp", "https://b\u{fc}cher.corp"),
            ("*.b\u{fc}cher.corp", "https://p.xn--bcher-kva.corp"),
            ("[::1]", "https://[::1]"),
            ("0:0:0:0:0:0:0:1", "https://[::1]"),
            ("127.1", "https://127.0.0.1"),
            ("10.0.0.1", "https://[::ffff:10.0.0.1]"),
            ("::ffff:10.0.0.1", "https://10.0.0.1"),
        ] {
            let policy = LoginPolicy::new([entry]).unwrap();
            assert!(policy.allows(&Proxy::parse(url).unwrap()), "{entry}");
        }
    }

    /// One that could not match says so, whatever the others are.
    #[test]
    fn an_entry_that_is_no_host_is_an_error() {
        for entry in [
            "",
            "*",
            "*.",
            "*.*.corp",
            "p*.corp",
            "p.corp:8080",
            "https://p.corp",
            "[::1]:8080",
            "*.10.0.0.1",
            "p..corp",
        ] {
            let policy = LoginPolicy::new(["p.corp", entry]);
            assert!(matches!(policy, Err(InvalidLoginHost)), "{entry}");
        }
    }
}
