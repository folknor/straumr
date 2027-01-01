//! Certificate names and the constraints against which they are compared.
use crate::ident::{DnsName, ReferenceName, looks_like_ip_literal, strip_trailing_dot};
use alloc::string::String;

/// True if the DNS name `s` has an empty label: a leading dot, `..`, or
/// more than one trailing dot (a single trailing dot, the explicit-FQDN
/// form, is not an empty label). Such a name is no valid host name, and
/// stripping only one trailing dot left `victim.com..` distinct from (and so
/// outside an excluded subtree for) `victim.com`.
pub(crate) fn has_empty_dns_label(s: &str) -> bool {
    let s = strip_trailing_dot(s);
    s.split('.').any(str::is_empty)
}

/// True if `s` can be compared with a host name as it stands: labels of ASCII
/// letters, digits, `-` and `_`, none of them empty. Anything else (`%2e`, a
/// wildcard, a URL, a letter outside ASCII) may denote a host that a comparison
/// of the text does not find. A trailing dot is for the caller to strip.
#[cfg(test)]
pub(crate) fn is_plain_host(s: &str) -> bool {
    ComparableHost::labels(s).is_some()
}

/// ASCII labels ready for literal comparison. This makes no claim about
/// DNS lengths or hyphens at label boundaries, unlike a reference name.
#[derive(Clone, Copy)]
pub(crate) struct ComparableHost<'a>(&'a str);

fn ends_with_ascii(name: &str, suffix: &str) -> bool {
    name.len() >= suffix.len()
        && name.as_bytes()[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

fn domain_or_below(name: &str, domain: &str) -> bool {
    ends_with_ascii(name, domain)
        && (name.len() == domain.len() || name.as_bytes()[name.len() - domain.len() - 1] == b'.')
}

impl<'a> ComparableHost<'a> {
    pub(crate) fn equals(self, name: &str) -> bool {
        self.0.eq_ignore_ascii_case(name)
    }
    pub(crate) fn below(self, suffix: &str) -> bool {
        self.0.len() > suffix.len() && ends_with_ascii(self.0, suffix)
    }
    pub(crate) fn text(self) -> &'a str {
        self.0
    }
    pub(crate) fn parse(s: &'a str) -> Option<Self> {
        Self::labels(strip_trailing_dot(s))
    }
    /// A constraint can also be a suffix including the label separator.
    pub(crate) fn constraint(s: &'a str) -> Option<&'a str> {
        let value = strip_trailing_dot(s);
        Self::labels(value.strip_prefix('.').unwrap_or(value)).map(|_| value)
    }
    fn labels(s: &'a str) -> Option<Self> {
        s.split('.')
            .all(|label| !label.is_empty() && label.bytes().all(label_byte))
            .then_some(Self(s))
    }
}

/// The authority of a URI (`scheme://[userinfo@]host[:port]/...`) that names a host. Issuance
/// makes a constraint of the host, and verification holds the host against one, so
/// both have to find the same. How much of the rest has to be sound is up to each.
#[derive(Clone, Copy)]
pub(crate) struct UriAuthority<'a> {
    pub(crate) userinfo: Option<&'a str>,
    /// Not empty, and not shaped like an address.
    pub(crate) host: &'a str,
    /// What follows the colon, which need not be a number.
    pub(crate) port: Option<&'a str>,
}

impl<'a> UriAuthority<'a> {
    /// `None` when the URI has no authority (`mailto:`, `urn:`, ...), an empty
    /// host, or an IP-literal host (`[::1]`, `10.0.0.1`).
    ///
    /// `backslash_ends_authority` picks how a `\` in the authority is read:
    /// RFC 3986 does not allow it there (so a lenient parser keeps it in the
    /// userinfo/host), while WHATWG URL parsing treats it as `/` for the special
    /// schemes (`https://evil.example\@victim.example/` is a request to
    /// `evil.example`).
    pub(crate) fn parse(uri: &'a str, backslash_ends_authority: bool) -> Option<Self> {
        let (scheme, rest) = uri.split_once(':')?;
        // RFC 3986 §3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
        let mut scheme = scheme.bytes();
        if !scheme.next()?.is_ascii_alphabetic()
            || !scheme.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return None;
        }
        let rest = rest.strip_prefix("//")?;
        let end =
            rest.find(|c| matches!(c, '/' | '?' | '#') || (backslash_ends_authority && c == '\\'));
        let authority = &rest[..end.unwrap_or(rest.len())];
        let (userinfo, host_port) = match authority.rsplit_once('@') {
            Some((userinfo, host_port)) => (Some(userinfo), host_port),
            None => (None, authority),
        };
        // `[...]` is an IP-literal (IPv6 or IPvFuture); a bare host never contains
        // ':' so the split is unambiguous for the reg-name case.
        if host_port.starts_with('[') {
            return None;
        }
        let (host, port) = match host_port.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (host_port, None),
        };
        (!host.is_empty() && !looks_like_ip_literal(host)).then_some(Self {
            userinfo,
            host,
            port,
        })
    }
}

pub(crate) fn label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

/// Preserve the wire spelling for display. All matching uses the normalized form.
#[derive(Clone, Copy)]
pub(crate) struct PresentedDns<T> {
    encoded: T,
    len: usize,
    wildcard: bool,
}

impl PresentedDns<String> {
    pub(crate) fn borrow(&self) -> PresentedDns<&str> {
        PresentedDns {
            encoded: &self.encoded,
            len: self.len,
            wildcard: self.wildcard,
        }
    }
}

impl<'a> PresentedDns<&'a str> {
    pub(crate) fn owned(self) -> PresentedDns<String> {
        PresentedDns {
            encoded: self.encoded.into(),
            len: self.len,
            wildcard: self.wildcard,
        }
    }
    pub(crate) fn split_pattern(host: &str) -> Option<&str> {
        host.strip_prefix("*.")
    }
    pub(crate) fn parse(encoded: &'a str) -> Result<Self, crate::x509::Error> {
        use crate::x509::{Error, Fault};
        if looks_like_ip_literal(encoded) {
            return Err(Error::Malformed(Fault::DnsNameIsAddress));
        }
        if has_empty_dns_label(encoded) {
            return Err(Error::Malformed(Fault::DnsNameLabel));
        }
        let normalized = strip_trailing_dot(encoded);
        Ok(Self {
            encoded,
            len: normalized.len(),
            wildcard: Self::split_pattern(normalized).is_some(),
        })
    }
    pub(crate) fn encoded(self) -> &'a str {
        self.encoded
    }
    fn normalized(self) -> &'a str {
        &self.encoded[..self.len]
    }
    fn wildcard_suffix(self) -> Option<&'a str> {
        self.wildcard.then(|| &self.normalized()[2..])
    }
    pub(crate) fn matches(self, host: &DnsName, allowed: impl FnOnce(&str) -> bool) -> bool {
        let name = host.as_str();
        match self.wildcard_suffix() {
            None => self.normalized().eq_ignore_ascii_case(name),
            Some(suffix) => name
                .split_once('.')
                .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(suffix) && allowed(rest)),
        }
    }
    pub(crate) fn within(self, domain: &str) -> bool {
        domain_or_below(self.normalized(), domain)
    }
    pub(crate) fn has_suffix(self, suffix: &str) -> bool {
        ends_with_ascii(self.normalized(), suffix)
    }
    pub(crate) fn wildcard_covers(self, domain: &str) -> bool {
        self.wildcard_suffix()
            .is_some_and(|apex| domain_or_below(domain, apex))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct MailboxParts<'a> {
    pub(crate) local: &'a str,
    pub(crate) host: ComparableHost<'a>,
}
impl<'a> MailboxParts<'a> {
    pub(crate) fn parse(value: &'a str) -> Option<Self> {
        let (local, host) = value.rsplit_once('@')?;
        if local.is_empty() || local.contains('@') || !host.is_ascii() {
            return None;
        }
        ReferenceName::parse(host).ok()?;
        Some(Self {
            local,
            host: ComparableHost::parse(host)?,
        })
    }
}

impl ReferenceName {
    /// Parse and deduplicate concrete hosts, charging the issuance limit
    /// for every input, including a repeated name.
    pub fn parse_hosts(
        names: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Result<alloc::vec::Vec<Self>, crate::x509::Error> {
        use crate::x509::{Error, Fault, ParseLimit};
        let mut hosts = alloc::vec::Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (index, name) in names.into_iter().enumerate() {
            ParseLimit::Hosts.check(index + 1)?;
            let name = Self::parse(name.as_ref()).map_err(|_| Error::Malformed(Fault::HostName))?;
            if seen.insert(name.clone()) {
                hosts.push(name);
            }
        }
        Ok(hosts)
    }
}
