//! Which targets skip the proxy, in the syntax of each settings source.
use crate::proxy::{Target, split_port};
use std::net::IpAddr;

/// The syntax a list is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Dialect {
    /// `NO_PROXY`. A bare name covers its subdomains.
    NoProxy,
    /// Windows `ProxyOverride`, with `<local>` for a name without a dot.
    WinInet,
    MacOs,
    /// GNOME and MATE `ignore-hosts`.
    GSettings,
    /// `NoProxyFor`. A bare name covers its subdomains.
    Kde,
    /// `NoProxyFor` listing the hosts that do use the proxy.
    KdeReversed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Rule {
    Everything,
    Local,
    Exact(String),
    /// The name and everything below it.
    Suffix(String),
    Glob(String),
    /// A glob of digits, such as `10.*`. It never matches a name.
    AddressGlob(String),
    Network(IpAddr, u8),
}

/// A parsed bypass list. Rules compare the host as written: an address rule
/// matches address literals and never causes a DNS lookup.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Bypass {
    rules: Vec<(Rule, Option<u16>)>,
    skipped: Vec<String>,
    reversed: bool,
    pub(crate) loopback: bool,
}

impl std::fmt::Debug for Bypass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bypass").finish_non_exhaustive()
    }
}

impl Bypass {
    pub fn parse(text: &str, dialect: Dialect) -> Self {
        let comma = if dialect == Dialect::WinInet {
            ';'
        } else {
            ','
        };
        Self::from_entries(
            text.split(|c: char| c == comma || c.is_whitespace()),
            dialect,
        )
    }
    pub fn from_entries<'a>(entries: impl IntoIterator<Item = &'a str>, dialect: Dialect) -> Self {
        let mut list = Self {
            reversed: dialect == Dialect::KdeReversed,
            // Discovered settings keep loopback traffic on this machine, as
            // browsers and Go do. An explicit configuration clears this.
            // Localhost names are included for routing without consulting DNS.
            loopback: true,
            ..Self::default()
        };
        for entry in entries.into_iter().map(str::trim).filter(|e| !e.is_empty()) {
            if entry.eq_ignore_ascii_case("<-loopback>") {
                list.loopback = false;
            } else if let Some(rule) = parse(entry, dialect) {
                list.rules.push(rule);
            } else {
                list.skipped.push(entry.into());
                straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyBypassEntrySkipped);
            }
        }
        list
    }
    /// Entries that could not be read. Their hosts keep using the proxy.
    pub fn skipped(&self) -> &[String] {
        &self.skipped
    }
    pub fn matches(&self, target: &Target) -> bool {
        let ip = target.ip();
        let host = target.host();
        let host = host.strip_suffix('.').unwrap_or(&host);
        if self.loopback
            && (host == "localhost"
                || host.ends_with(".localhost")
                || ip.is_some_and(|a| a.is_loopback()))
        {
            return true;
        }
        let listed = self.rules.iter().any(|(rule, port)| {
            port.is_none_or(|p| p == target.port)
                && match rule {
                    Rule::Everything => true,
                    Rule::Local => ip.is_none() && !host.contains('.'),
                    Rule::Exact(name) => host == name,
                    Rule::Suffix(name) => {
                        ip.is_none()
                            && host
                                .strip_suffix(name.as_str())
                                // A bypass covers both the apex and its subdomains.
                                .is_some_and(|front| front.is_empty() || front.ends_with('.'))
                    }
                    Rule::Glob(pattern) => glob(pattern, host),
                    Rule::AddressGlob(pattern) => ip.is_some_and(|a| glob(pattern, &a.to_string())),
                    Rule::Network(network, bits) => {
                        ip.is_some_and(|a| contains(*network, *bits, a))
                    }
                }
        });
        listed != self.reversed
    }
}

fn parse(entry: &str, dialect: Dialect) -> Option<(Rule, Option<u16>)> {
    // WinINet and KDE lists sometimes carry a scheme.
    let entry = entry
        .split_once("://")
        .map_or(entry, |(_, rest)| rest.trim_end_matches('/'));
    let entry = entry.to_ascii_lowercase();
    match entry.as_str() {
        "*" => return Some((Rule::Everything, None)),
        "<local>" => return Some((Rule::Local, None)),
        _ => {}
    }
    if let Some((address, rest)) = entry.split_once('/') {
        let (bits, port) = split_port(rest)?;
        return Some((network(address, bits)?, port));
    }
    let (host, port) = split_port(&entry)?;
    let host = host.strip_suffix('.').unwrap_or(host);
    let literal = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = literal.split('%').next()?.parse::<IpAddr>() {
        let ip = ip.to_canonical();
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        return Some((Rule::Network(ip, bits), port));
    }
    if host.contains(['[', ']', '<', '>', '@', '\\', ':']) {
        return None;
    }
    let below = host.strip_prefix("*.").or(host.strip_prefix('.'));
    if let Some(name) = below
        && !name.contains(['*', '?'])
    {
        return Some((Rule::Suffix(idna(name)?), port));
    }
    if host.contains(['*', '?']) {
        let numeric = host
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'*' | b'?'));
        let rule = if numeric && host.bytes().any(|b| b.is_ascii_digit()) {
            Rule::AddressGlob(host.into())
        } else {
            Rule::Glob(host.into())
        };
        return Some((rule, port));
    }
    let name = idna(host)?;
    let covers = matches!(
        dialect,
        Dialect::NoProxy | Dialect::Kde | Dialect::KdeReversed
    );
    let rule = if covers {
        Rule::Suffix(name)
    } else {
        Rule::Exact(name)
    };
    Some((rule, port))
}
/// Targets are in their ASCII form, so a listed name has to be as well.
fn idna(name: &str) -> Option<String> {
    match url::Host::parse(name).ok()? {
        url::Host::Domain(d) => Some(d),
        _ => None,
    }
}
/// `10.0.0.0/8`, `[2001:db8::]/32` and the macOS short form `169.254/16`.
fn network(address: &str, bits: &str) -> Option<Rule> {
    if bits.is_empty() || !bits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let bits: u8 = bits.parse().ok()?;
    let mut address = address
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if !address.contains(':') {
        for _ in address.split('.').count()..4 {
            address.push_str(".0");
        }
    }
    let address: IpAddr = address.parse().ok()?;
    if bits > if address.is_ipv4() { 32 } else { 128 } {
        return None;
    }
    Some(match address.to_canonical() {
        v4 @ IpAddr::V4(_) if address.is_ipv6() && bits >= 96 => Rule::Network(v4, bits - 96),
        _ => Rule::Network(address, bits),
    })
}
pub(crate) fn contains(network: IpAddr, bits: u8, address: IpAddr) -> bool {
    match (network, address) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            (n.to_bits() ^ a.to_bits()) & mask == 0
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            (n.to_bits() ^ a.to_bits()) & mask == 0
        }
        _ => false,
    }
}
/// `*` and `?` wildcards, for patterns the operator wrote.
pub(crate) fn glob(pattern: &str, text: &str) -> bool {
    let mut steps = u64::MAX;
    glob_within(pattern, text, &mut steps).unwrap_or(false)
}
/// `*` any run of characters and `?` exactly one character, line terminators
/// included; everything else is literal. Backtracks to the last star only, so
/// the worst case is len(pattern) x len(text) steps: each step costs one of
/// `steps`, and None means they ran out. Adapted from rama-pac's `glob_match`
/// under MIT. See NOTICE.
pub(crate) fn glob_within(pattern: &str, text: &str, steps: &mut u64) -> Option<bool> {
    let (mut p, mut t) = (0, 0);
    // The last star, and how much of the text it has swallowed so far.
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        *steps = steps.checked_sub(1)?;
        let actual = text[t..].chars().next();
        match pattern[p..].chars().next() {
            Some('*') => {
                star = Some((p, t));
                p += 1;
            }
            Some('?') => {
                t += actual.map_or(1, char::len_utf8);
                p += 1;
            }
            Some(c) if Some(c) == actual => {
                t += c.len_utf8();
                p += c.len_utf8();
            }
            _ => {
                // Let the last star swallow one more character and retry.
                let Some((at, from)) = star else {
                    return Some(false);
                };
                let Some(swallow) = text[from..].chars().next() else {
                    return Some(false);
                };
                p = at + 1;
                t = from + swallow.len_utf8();
                star = Some((at, t));
            }
        }
    }
    Some(pattern[p..].chars().all(|c| c == '*'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hits(list: &str, dialect: Dialect, url: &str) -> bool {
        Bypass::parse(list, dialect).matches(&Target::parse(url).unwrap())
    }
    #[test]
    fn no_proxy_table() {
        for (list, url, expected) in [
            ("example.com", "http://example.com/", true),
            ("example.com", "http://EXAMPLE.com./", true),
            ("example.com", "http://a.b.example.com/", true),
            ("example.com", "http://notexample.com/", false),
            (".example.com", "http://example.com/", true),
            (".example.com", "http://a.example.com/", true),
            ("*.example.com", "http://a.example.com/", true),
            ("example.com.", "http://example.com/", true),
            ("a.x, b.x c.x", "http://c.x/", true),
            ("a.x,,  ,b.x", "http://b.x/", true),
            ("", "http://b.x/", false),
            ("*", "http://anywhere.x/", true),
            ("*", "http://192.0.2.1/", true),
            ("a.x,*", "http://b.x/", true),
            ("b\u{fc}cher.example", "http://b\u{fc}cher.example/", true),
            // Ports.
            ("h.x:8443", "https://h.x:8443/", true),
            ("h.x:8443", "https://h.x/", false),
            ("h.x:443", "https://a.h.x/", true),
            ("h.x:443", "http://h.x/", false),
            ("[2001:db8::1]:80", "http://[2001:db8::1]/", true),
            ("[2001:db8::1]:80", "https://[2001:db8::1]/", false),
            ("10.0.0.0/8:8080", "http://10.1.1.1:8080/", true),
            ("10.0.0.0/8:8080", "http://10.1.1.1/", false),
            // IPv4.
            ("10.0.0.0/8", "http://10.255.1.2/", true),
            ("10.0.0.0/8", "http://11.0.0.1/", false),
            ("10.1.2.3/8", "http://10.9.9.9/", true),
            ("0.0.0.0/0", "http://203.0.113.9/", true),
            ("0.0.0.0/0", "http://[2001:db8::1]/", false),
            ("192.0.2.7/32", "http://192.0.2.7/", true),
            ("192.0.2.7/32", "http://192.0.2.6/", false),
            ("192.0.2.7", "http://192.0.2.7/", true),
            ("169.254/16", "http://169.254.9.9/", true),
            ("10.0.0.0/33", "http://10.0.0.0/", false),
            ("10.0.0.0/+8", "http://10.0.0.1/", false),
            // Address rules never match names.
            ("10.0.0.0/8", "http://ten.example/", false),
            ("10.*", "http://10.2.3.4/", true),
            ("10.*", "http://10.evil.example/", false),
            // IPv6.
            ("2001:db8::/32", "http://[2001:db8:ffff::1]/", true),
            ("[2001:db8::]/32", "http://[2001:db8::1]/", true),
            ("[2001:db8::]/32:81", "http://[2001:db8::1]:81/", true),
            ("2001:db8::/32", "http://[2001:db9::1]/", false),
            ("2001:db8::1", "http://[2001:DB8:0::1]/", true),
            ("::/0", "http://[2001:db8::1]/", true),
            ("::/0", "http://192.0.2.1/", false),
            ("10.0.0.0/8", "http://[::ffff:10.0.0.1]/", true),
            ("::ffff:10.0.0.0/104", "http://10.0.0.1/", true),
            // Loopback is implicit for discovered lists.
            ("", "http://localhost:3000/", true),
            ("", "http://a.localhost/", true),
            ("", "http://127.9.9.9/", true),
            ("", "http://[::1]/", true),
            ("", "http://localhost.evil.example/", false),
            ("<-loopback>", "http://127.0.0.1/", false),
            ("<-loopback>", "http://localhost/", false),
        ] {
            assert_eq!(hits(list, Dialect::NoProxy, url), expected, "{list} {url}");
        }
    }
    #[test]
    fn other_dialects() {
        use Dialect::*;
        for (dialect, list, url, expected) in [
            (WinInet, "example.com", "http://example.com/", true),
            (WinInet, "example.com", "http://a.example.com/", false),
            (WinInet, "*.corp;<local>", "http://x.corp/", true),
            (WinInet, "*.corp;<local>", "http://intranet/", true),
            (WinInet, "*.corp;<local>", "http://intranet.x/", false),
            (WinInet, "<local>", "http://[2001:db8::1]/", false),
            (
                WinInet,
                "192.168.*;http://h.x/",
                "http://192.168.4.4/",
                true,
            ),
            (WinInet, "192.168.*;http://h.x/", "https://h.x/", true),
            (WinInet, "w?w.x", "http://wow.x/", true),
            (GSettings, "a.x", "http://b.a.x/", false),
            (MacOs, "169.254/16", "http://169.254.1.1/", true),
            (Kde, "a.x", "http://b.a.x/", true),
            (KdeReversed, "a.x", "http://b.a.x/", false),
            (KdeReversed, "a.x", "http://other.x/", true),
            (KdeReversed, "a.x", "http://localhost/", true),
        ] {
            assert_eq!(
                hits(list, dialect, url),
                expected,
                "{dialect:?} {list} {url}"
            );
        }
    }
    #[test]
    fn unreadable_entries_are_reported() {
        let list = Bypass::parse("ok.x,[bad,10.0.0.0/99,h:port,<subnet>", Dialect::NoProxy);
        assert_eq!(
            list.skipped(),
            ["[bad", "10.0.0.0/99", "h:port", "<subnet>"]
        );
    }
    proptest::proptest! {
        #[test]
        fn any_list_parses(text in ".{0,200}", host in "[a-z0-9.]{1,40}") {
            if let Ok(target) = Target::new("http", &host, 80) {
                for d in [Dialect::NoProxy, Dialect::WinInet, Dialect::KdeReversed] {
                    Bypass::parse(&text, d).matches(&target);
                }
            }
        }
        #[test]
        fn cidr_agrees_with_a_bit_by_bit_model(n: u32, a: u32, bits in 0u8..=32) {
            let model = (0..bits).all(|i| (n >> (31 - i)) & 1 == (a >> (31 - i)) & 1);
            let (n, a) = (std::net::Ipv4Addr::from(n), std::net::Ipv4Addr::from(a));
            proptest::prop_assert_eq!(contains(n.into(), bits, a.into()), model);
        }
        #[test]
        fn cidr6_agrees_with_a_single_flipped_bit(n: u128, flip in 0u32..128, bits in 0u8..=128) {
            let a = n ^ (1 << (127 - flip));
            let (n, a) = (std::net::Ipv6Addr::from(n), std::net::Ipv6Addr::from(a));
            proptest::prop_assert_eq!(contains(n.into(), bits, a.into()), flip >= u32::from(bits));
        }
    }
}
