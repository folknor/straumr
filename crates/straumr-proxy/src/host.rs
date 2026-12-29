//! Host syntax and classification shared by routes, bypass and login policy.
use std::{borrow::Cow, fmt, hash::Hash, net::IpAddr};
use url::Host;

pub(crate) use straumr_http_core::grammar::Loopback;

/// Which host it is, of a proxy, a target or an entry of a list. `10.0.0.1` and
/// `::ffff:10.0.0.1` are the same peer, so equality and hashing go by the canonical host. Only a
/// mapped address needs a separate spelling, for dialing, certificate names and authorities. It
/// is shown as it was spelled, an IPv6 address in brackets.
#[derive(Clone, Debug, Eq)]
pub(crate) struct HostName {
    identity: Host<String>,
    mapped: bool,
}

impl HostName {
    fn new(host: Host<String>) -> Self {
        if let Host::Ipv6(v6) = host
            && let IpAddr::V4(v4) = v6.to_canonical()
        {
            return Self {
                identity: Host::Ipv4(v4),
                mapped: true,
            };
        }
        Self {
            identity: host,
            mapped: false,
        }
    }

    pub fn identity(&self) -> &Host<String> {
        &self.identity
    }

    fn spelling(&self) -> Cow<'_, Host<String>> {
        match self.identity {
            Host::Ipv4(v4) if self.mapped => Cow::Owned(Host::Ipv6(v4.to_ipv6_mapped())),
            _ => Cow::Borrowed(&self.identity),
        }
    }

    /// As it was spelled, without brackets.
    pub fn bare(&self) -> String {
        match &*self.spelling() {
            Host::Domain(d) => d.clone(),
            Host::Ipv4(v4) => v4.to_string(),
            Host::Ipv6(v6) => v6.to_string(),
        }
    }

    /// The address, if it is one: of a mapped one the IPv4 address.
    pub fn ip(&self) -> Option<IpAddr> {
        match self.identity {
            Host::Ipv4(v4) => Some(IpAddr::V4(v4)),
            Host::Ipv6(v6) => Some(IpAddr::V6(v6)),
            Host::Domain(_) => None,
        }
    }

    pub fn loopback(&self) -> Option<Loopback> {
        use straumr_http_core::grammar::Host as Endpoint;
        match &self.identity {
            Host::Domain(name) => Endpoint::Name(name.as_str()),
            Host::Ipv4(ip) => Endpoint::V4(*ip),
            Host::Ipv6(ip) => Endpoint::V6(*ip),
        }
        .loopback()
    }
}

impl From<IpAddr> for HostName {
    fn from(address: IpAddr) -> Self {
        Self::new(match address {
            IpAddr::V4(ip) => Host::Ipv4(ip),
            IpAddr::V6(ip) => Host::Ipv6(ip),
        })
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.spelling().fmt(f)
    }
}

impl PartialEq for HostName {
    fn eq(&self, other: &Self) -> bool {
        self.identity == other.identity
    }
}

impl Hash for HostName {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.identity.hash(state);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    V4,
    V6,
}
impl Family {
    pub fn of(address: IpAddr) -> Self {
        match address.to_canonical() {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }
}

/// A bare or bracketed host. IDNA and IPv4 shorthand are normalized, so
/// nothing that could split a request line or a SOCKS field gets through.
pub(crate) fn parse_host(text: &str) -> Option<HostName> {
    if let Ok(v6) = text.parse::<std::net::Ipv6Addr>() {
        return Some(HostName::new(Host::Ipv6(v6)));
    }
    let host = match Host::parse(text).ok()? {
        Host::Domain(mut d) => {
            if d.ends_with('.') {
                d.pop();
            }
            if !fits_dns(&d, 0) {
                return None;
            }
            Host::Domain(d)
        }
        host => host,
    };
    Some(HostName::new(host))
}
/// Whether DNS can have this name, which is in ASCII and without the root dot, with
/// `reserved` more bytes in front of it.
pub(crate) fn fits_dns(name: &str, reserved: usize) -> bool {
    // The wire format costs two more bytes: the first length and the root.
    reserved + name.len() <= 253 && name.split('.').all(|label| (1..=63).contains(&label.len()))
}
pub(crate) fn parse_port(port: &str) -> Option<u16> {
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port.parse().ok().filter(|p| *p != 0)
}

/// `host`, `host:port`, `[v6]`, `[v6]:port` or a bare IPv6 address.
pub(crate) fn split_port(text: &str) -> Option<(&str, Option<u16>)> {
    if text.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some((text, None));
    }
    let after_bracket = text.rfind(']').map_or(0, |i| i + 1);
    match text[after_bracket..].rfind(':') {
        None => Some((text, None)),
        Some(i) => {
            let (host, port) = text.split_at(after_bracket + i);
            Some((host, Some(parse_port(&port[1..])?)))
        }
    }
}

/// The hosts that an entry of a list means. Made from text only here, by the rules that
/// the hosts it is compared with have gone through too: any others, and an entry could
/// be one that never matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HostPattern {
    Exact(HostName),
    Below { domain: String, apex: bool },
}
impl HostPattern {
    pub(crate) fn exact(text: &str) -> Option<Self> {
        literal(text).map(Self::Exact)
    }
    pub(crate) fn below(text: &str, apex: bool) -> Option<Self> {
        let Host::Domain(domain) = literal(text)?.identity else {
            return None;
        };
        Some(Self::Below { domain, apex })
    }
    /// A wildcard operates on ASCII bytes. IDNA encodes a whole label at once,
    /// so a wildcard inside a Unicode label has no equivalent ASCII spelling.
    pub(crate) fn glob(text: &str) -> Option<String> {
        let mut pattern = String::new();
        for label in text.split(['.', '。', '．', '｡']) {
            if label.is_empty() {
                return None;
            }
            if !pattern.is_empty() {
                pattern.push('.');
            }
            if label.contains(['*', '?']) {
                if !label.is_ascii() {
                    return None;
                }
                pattern.push_str(label);
            } else {
                // A numeric label on its own would parse as an IPv4 address.
                let Host::Domain(name) = literal(&format!("{label}.test"))?.identity else {
                    return None;
                };
                pattern.push_str(name.strip_suffix(".test")?);
            }
        }
        Some(pattern)
    }
    pub(crate) fn is_name(&self) -> bool {
        match self {
            Self::Below { .. } => true,
            Self::Exact(host) => matches!(host.identity(), Host::Domain(_)),
        }
    }
    pub(crate) fn matches(&self, host: &HostName) -> bool {
        match (self, host.identity()) {
            (Self::Exact(own), _) => own == host,
            (Self::Below { domain, apex }, Host::Domain(host)) => {
                (*apex && host == domain)
                    || host
                        .strip_suffix(domain.as_str())
                        .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))
            }
            (Self::Below { .. }, _) => false,
        }
    }
}
/// URLs allow a `*` in a host. In a list it is a wildcard in a place where there can be
/// none. It is looked for afterwards, since IDNA and percent-encoding can write it in
/// other ways.
fn literal(text: &str) -> Option<HostName> {
    parse_host(text)
        .filter(|host| !matches!(host.identity(), Host::Domain(name) if name.contains('*')))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_names_are_distinct_from_addresses() {
        for name in ["localhost", "name.localhost.", "LOCALHOST."] {
            assert!(matches!(
                parse_host(name).unwrap().loopback(),
                Some(Loopback::Localhost)
            ));
        }
        for address in ["127.1", "[::1]", "::ffff:127.0.0.1"] {
            assert!(matches!(
                parse_host(address).unwrap().loopback(),
                Some(Loopback::Literal(_))
            ));
        }
        for remote in ["notlocalhost", "localhost.test", "192.0.2.1"] {
            assert!(parse_host(remote).unwrap().loopback().is_none());
        }
    }

    #[test]
    fn apex_policy_and_label_boundary() {
        for apex in [false, true] {
            let pattern = HostPattern::below("example.test", apex).unwrap();
            let matches = |host| pattern.matches(&parse_host(host).unwrap());
            assert_eq!(matches("example.test"), apex);
            assert!(matches("sub.example.test"));
            assert!(!matches("notexample.test"));
        }
    }

    #[test]
    fn a_pattern_is_a_host_and_an_address_has_nothing_below_it() {
        for text in [
            "",
            ".",
            "a..",
            "a..b",
            "*",
            "a.*",
            "a%2Ab.x",
            "\u{ff0a}.x",
            "a:1",
            "a b",
        ] {
            assert_eq!(HostPattern::exact(text), None, "{text}");
            assert_eq!(HostPattern::below(text, true), None, "{text}");
        }
        for text in ["127.0.0.1", "127.1", "::1", "[::1]"] {
            assert!(HostPattern::exact(text).is_some(), "{text}");
            assert_eq!(HostPattern::below(text, true), None, "{text}");
        }
    }
}
