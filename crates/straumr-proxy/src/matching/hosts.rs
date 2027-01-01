//! Entries of a list that name hosts.
use crate::host::{HostName, parse_host};
use url::Host;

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
        let Host::Domain(domain) = literal(text)?.into_identity() else {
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
                let Host::Domain(name) = literal(&format!("{label}.test"))?.into_identity() else {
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
