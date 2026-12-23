//! Host syntax and classification shared by routes, bypass and login policy.
use std::net::IpAddr;
use url::Host;

pub(crate) use straumr_http_core::grammar::Loopback;
pub(crate) fn loopback(host: &Host<String>) -> Option<Loopback> {
    use straumr_http_core::grammar::Host as Endpoint;
    match host {
        Host::Domain(name) => Endpoint::Name(name.as_str()),
        Host::Ipv4(ip) => Endpoint::V4(*ip),
        Host::Ipv6(ip) => Endpoint::V6(*ip),
    }
    .loopback()
}

pub(crate) fn ip(host: &Host<String>) -> Option<IpAddr> {
    match host {
        Host::Ipv4(v4) => Some(IpAddr::V4(*v4)),
        // ::ffff:10.0.0.1 is the same peer as 10.0.0.1.
        Host::Ipv6(v6) => Some(IpAddr::V6(*v6).to_canonical()),
        Host::Domain(_) => None,
    }
}
pub(crate) fn bare(host: &Host<String>) -> String {
    match host {
        Host::Domain(d) => d.clone(),
        Host::Ipv4(v4) => v4.to_string(),
        Host::Ipv6(v6) => v6.to_string(),
    }
}
/// A bare or bracketed host. IDNA and IPv4 shorthand are normalized, so
/// nothing that could split a request line or a SOCKS field gets through.
pub(crate) fn parse_host(text: &str) -> Option<Host<String>> {
    if let Ok(v6) = text.parse::<std::net::Ipv6Addr>() {
        return Some(Host::Ipv6(v6));
    }
    match Host::parse(text).ok()? {
        Host::Domain(mut d) => {
            if d.ends_with('.') {
                d.pop();
            }
            // After IDNA and removal of the root dot, DNS wire format
            // costs two more bytes (the first length and the root).
            if d.len() > 253 || d.split('.').any(|label| !(1..=63).contains(&label.len())) {
                return None;
            }
            Some(Host::Domain(d))
        }
        host => Some(host),
    }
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

/// A DNS label match. Callers normalize names according to their own syntax.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HostPattern {
    Exact(String),
    Domain { name: String, apex: bool },
}

impl HostPattern {
    pub(crate) fn matches(&self, host: &str) -> bool {
        match self {
            Self::Exact(name) => host == name,
            Self::Domain { name, apex } => {
                (*apex && host == name)
                    || host
                        .strip_suffix(name.as_str())
                        .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))
            }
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
                loopback(&parse_host(name).unwrap()),
                Some(Loopback::Localhost)
            ));
        }
        for address in ["127.1", "[::1]", "::ffff:127.0.0.1"] {
            assert!(matches!(
                loopback(&parse_host(address).unwrap()),
                Some(Loopback::Literal(_))
            ));
        }
        for remote in ["notlocalhost", "localhost.test", "192.0.2.1"] {
            assert!(loopback(&parse_host(remote).unwrap()).is_none());
        }
    }

    #[test]
    fn apex_policy_and_label_boundary() {
        for apex in [false, true] {
            let pattern = HostPattern::Domain {
                name: "example.test".into(),
                apex,
            };
            assert_eq!(pattern.matches("example.test"), apex);
            assert!(pattern.matches("sub.example.test"));
            assert!(!pattern.matches("notexample.test"));
        }
    }
}
