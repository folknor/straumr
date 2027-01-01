//! Which host it is: syntax, identity and classification.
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

    pub fn into_identity(self) -> Host<String> {
        self.identity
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
}
