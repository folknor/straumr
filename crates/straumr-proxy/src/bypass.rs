//! Which targets skip the proxy, in the syntax of each settings source.
use crate::host::HostPattern;
use crate::{Target, TargetScheme, host::split_port};
use std::net::IpAddr;

/// The syntax a list is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Dialect {
    /// `NO_PROXY`. A bare name covers its subdomains.
    NoProxy,
    /// Windows `ProxyOverride`, with `<local>` for a name without a dot.
    /// `*.example.com` leaves out `example.com` itself.
    WinInet,
    /// The `ExceptionsList` of macOS. `*.example.com` and `.example.com` leave
    /// out `example.com` itself.
    MacOs,
    /// `ignore-hosts`, which GNOME and MATE share, as GLib reads it. A bare name
    /// covers its subdomains. There are no wildcards but a leading `*.`, and
    /// no schemes, short networks or networks with a port.
    GSettings,
    /// `NoProxyFor`. A bare name covers its subdomains.
    Kde,
    /// `NoProxyFor` listing the hosts that do use the proxy.
    KdeReversed,
}

impl Dialect {
    fn separator(self) -> char {
        if self == Self::WinInet { ';' } else { ',' }
    }
}

/// Whether this list owns the implicit loopback exception.
#[derive(Clone, Copy)]
pub(crate) enum Context {
    Standalone,
    Explicit,
    AlreadyApplied,
}

/// Which part of a bypass entry was unreadable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassProblem {
    Unreadable,
    Scheme,
    Network,
    HostOrPort,
}

/// An unreadable rule. The original text can contain private names.
#[derive(Clone, PartialEq, Eq)]
pub struct SkippedBypass {
    /// Zero-based among nonblank entries, including unreadable ones and directives.
    pub index: crate::model::BypassIndex,
    pub reason: BypassProblem,
    text: String,
}
impl SkippedBypass {
    pub fn text(&self) -> &str {
        &self.text
    }
}
impl std::fmt::Debug for SkippedBypass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SkippedBypass")
            .field("index", &self.index)
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Rule {
    Everything,
    Local,
    Host(HostPattern),
    Glob(String),
    NameGlob(String),
    /// A glob of digits, such as `10.*`. It never matches a name.
    AddressGlob(String),
    Network(Prefix),
}

/// A rule, and the only protocol and port it holds for if it names them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    scheme: Option<TargetScheme>,
    rule: Rule,
    port: Option<u16>,
}

/// A WebSocket begins as a web request, so what is said of one holds for both.
fn same_protocol(a: &TargetScheme, b: &TargetScheme) -> bool {
    match (a, b) {
        (TargetScheme::Web(a), TargetScheme::Web(b)) => a.transport() == b.transport(),
        _ => a == b,
    }
}

/// A parsed bypass list. Rules compare the host as written: an address rule
/// matches address literals and never causes a DNS lookup.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Bypass {
    rules: Vec<Entry>,
    skipped: Vec<SkippedBypass>,
    reversed: bool,
    remove_loopback: bool,
}

impl std::fmt::Debug for Bypass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bypass")
            .field("rules", &self.rules.len())
            .field("skipped", &self.skipped.len())
            .field("reversed", &self.reversed)
            .field("loopback", &!self.remove_loopback)
            .finish()
    }
}

impl Bypass {
    /// Decode independently between separators. A damaged wildcard or directive
    /// must never be interpreted through a Unicode replacement character.
    pub(crate) fn bytes(bytes: &[u8], dialect: Dialect) -> Self {
        if let Ok(text) = std::str::from_utf8(bytes) {
            return Self::parse(text, dialect);
        }
        // Even a non-ASCII space next to a bad byte still separates entries.
        let mut offset = 0;
        let separators = bytes.utf8_chunks().flat_map(|chunk| {
            let base = offset;
            offset += chunk.valid().len() + chunk.invalid().len();
            chunk.valid().char_indices().filter_map(move |(at, c)| {
                (c == dialect.separator() || c.is_whitespace()).then_some((base + at, c.len_utf8()))
            })
        });
        let mut start = 0;
        let entries = separators.chain([(bytes.len(), 0)]).map(|(end, len)| {
            let entry = std::str::from_utf8(&bytes[start..end]).ok();
            start = end + len;
            entry
        });
        Self::native(entries, dialect)
    }
    pub fn parse(text: &str, dialect: Dialect) -> Self {
        Self::from_entries(
            text.split(|c: char| c == dialect.separator() || c.is_whitespace()),
            dialect,
        )
    }
    pub(crate) fn damaged(&self) -> bool {
        self.skipped
            .iter()
            .any(|entry| entry.reason == BypassProblem::Unreadable)
    }
    pub fn from_entries<'a>(entries: impl IntoIterator<Item = &'a str>, dialect: Dialect) -> Self {
        Self::native(entries.into_iter().map(Some), dialect)
    }
    pub(crate) fn native<'a>(
        entries: impl IntoIterator<Item = Option<&'a str>>,
        dialect: Dialect,
    ) -> Self {
        let mut list = Self {
            reversed: dialect == Dialect::KdeReversed,
            ..Self::default()
        };
        for (index, entry) in entries
            .into_iter()
            .filter(|entry| entry.is_none_or(|text| !text.trim().is_empty()))
            .enumerate()
        {
            let Some(entry) = entry.map(str::trim) else {
                list.skipped.push(SkippedBypass {
                    index: crate::model::BypassIndex::new(index),
                    reason: BypassProblem::Unreadable,
                    text: String::new(),
                });
                continue;
            };
            if entry.eq_ignore_ascii_case("<-loopback>") {
                list.remove_loopback = true;
            } else {
                match parse(entry, dialect) {
                    Ok(rule) => list.rules.push(rule),
                    Err(reason) => list.skipped.push(SkippedBypass {
                        index: crate::model::BypassIndex::new(index),
                        text: entry.into(),
                        reason,
                    }),
                }
            }
        }
        list
    }
    /// Entries that could not be read. Their hosts keep using the proxy. In a
    /// [`Dialect::KdeReversed`] list they could be any host, so with one of
    /// them every host uses it.
    pub fn skipped(&self) -> &[SkippedBypass] {
        &self.skipped
    }
    /// For whoever takes the list into use. Whoever only reads one has [`Self::skipped`].
    pub(crate) fn report_skipped(&self, list: crate::model::ProxyBypassList) {
        for event in self.skip_events(list) {
            straumr_diagnostics::report!(event);
        }
    }
    pub(crate) fn skip_events(
        &self,
        list: crate::model::ProxyBypassList,
    ) -> impl Iterator<Item = crate::telemetry::Event> {
        self.skipped.iter().map(
            move |entry| crate::telemetry::Event::ProxyBypassEntrySkipped {
                list,
                reversed: self.reversed,
                index: entry.index,
            },
        )
    }
    /// Whether the same is to be said of the entries of both that could not be read.
    pub(crate) fn skips_as(&self, other: &Self) -> bool {
        self.skipped == other.skipped
            && (self.skipped.is_empty() || self.reversed == other.reversed)
    }
    pub fn matches(&self, target: &Target) -> bool {
        self.in_context(target, Context::Standalone)
    }
    pub(crate) fn in_context(&self, target: &Target, context: Context) -> bool {
        if matches!(context, Context::Standalone)
            && !self.remove_loopback
            && target.host.loopback().is_some()
        {
            return true;
        }
        let ip = target.ip();
        let host = target.host();
        let host = host.as_str();
        let listed = self.rules.iter().any(|entry| {
            entry.port.is_none_or(|p| p == target.port())
                && (entry.scheme.as_ref()).is_none_or(|s| same_protocol(s, target.scheme()))
                && match &entry.rule {
                    Rule::Everything => true,
                    Rule::Local => ip.is_none() && !host.contains('.'),
                    Rule::Host(pattern) => pattern.matches(&target.host),
                    Rule::Glob(pattern) => glob(pattern, host),
                    Rule::NameGlob(pattern) => ip.is_none() && glob(pattern, host),
                    Rule::AddressGlob(pattern) => ip.is_some_and(|a| glob(pattern, &a.to_string())),
                    Rule::Network(prefix) => ip.is_some_and(|a| prefix.contains(a)),
                }
        });
        if self.reversed {
            // The host may be the one that an unreadable entry sends to the proxy.
            !listed && self.skipped.is_empty()
        } else {
            listed
        }
    }
}

/// `[scheme://]place`. An entry for one protocol says nothing of the others.
fn parse(entry: &str, syntax: Dialect) -> Result<Entry, BypassProblem> {
    if syntax == Dialect::GSettings {
        return parse_gsettings(entry);
    }
    let (scheme, place) = match entry.split_once("://") {
        Some((scheme, place)) => (
            Some(TargetScheme::parse(scheme).map_err(|_| BypassProblem::Scheme)?),
            place.trim_end_matches('/'),
        ),
        None => (None, entry),
    };
    let (rule, port) = parse_place(place, syntax).ok_or(if place.contains('/') {
        BypassProblem::Network
    } else {
        BypassProblem::HostOrPort
    })?;
    Ok(Entry { scheme, rule, port })
}
/// The forms that GLib documents for `GSimpleProxyResolver:ignore-hosts`. Of
/// anything else, such as `*`, `10.*` or `10.1.2.3/8`, GLib makes a name that no
/// host has, so on the desktop its hosts use the proxy. Here it is skipped, which
/// comes to the same and is reported.
///
/// A few entries mean more to GLib by accident: `10.1` covers 192.168.10.1, whose
/// text ends in it, port 0 or an empty one stands for every port, and larger ones
/// wrap around. Those are skipped too, since nobody named these hosts.
fn parse_gsettings(entry: &str) -> Result<Entry, BypassProblem> {
    if entry.contains("://") {
        return Err(BypassProblem::Scheme);
    }
    let entry_of = |rule, port| Entry {
        scheme: None,
        rule,
        port,
    };
    if let Some((address, bits)) = entry.split_once('/') {
        return (address.parse().ok())
            .and_then(|address| Prefix::parse(address, bits))
            .filter(|prefix| prefix.is_base())
            .map(|prefix| entry_of(Rule::Network(prefix.canonical()), None))
            .ok_or(BypassProblem::Network);
    }
    let place = || {
        let (host, port) = split_port(entry)?;
        let address = match host.strip_prefix('[') {
            // Brackets are only for an IPv6 address with a port.
            Some(inner) => {
                port?;
                let inner = inner.strip_suffix(']')?;
                Some(IpAddr::V6(inner.parse().ok()?))
            }
            None => host.parse().ok(),
        };
        if let Some(address) = address {
            return Some(entry_of(Rule::Network(Prefix::only(address)), port));
        }
        let name = (host.strip_prefix("*."))
            .or(host.strip_prefix('.'))
            .unwrap_or(host);
        Some(entry_of(Rule::Host(HostPattern::below(name, true)?), port))
    };
    place().ok_or(BypassProblem::HostOrPort)
}
fn parse_place(entry: &str, syntax: Dialect) -> Option<(Rule, Option<u16>)> {
    let entry = entry.to_ascii_lowercase();
    if let Some((address, rest)) = entry.split_once('/') {
        let (bits, port) = split_port(rest)?;
        return Some((network(address, bits)?, port));
    }
    let (written, port) = split_port(&entry)?;
    // A pattern of a name takes the root dot off by itself, and only one.
    let host = written.strip_suffix('.').unwrap_or(written);
    match written {
        "*" | "*." => return Some((Rule::Everything, port)),
        "<local>" if port.is_none() || syntax == Dialect::NoProxy => {
            return Some((Rule::Local, port));
        }
        _ => {}
    }
    let literal = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        return Some((Rule::Network(Prefix::only(ip)), port));
    }
    if host.contains(['[', ']', '<', '>', '@', '\\', ':']) {
        return None;
    }
    let below = written.strip_prefix("*.").or(written.strip_prefix('.'));
    if let Some(name) = below
        && !name.contains(['*', '?'])
    {
        // To Windows this is a wildcard before a dot like any other.
        // The CFNetwork that Apple published wants a label there too,
        // and a test in `system::cfnetwork` asks the present one.
        let apex = !matches!(syntax, Dialect::WinInet | Dialect::MacOs);
        return Some((Rule::Host(HostPattern::below(name, apex)?), port));
    }
    if host.contains(['*', '?']) {
        let numeric = host
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'*' | b'?'));
        let rule = if numeric && host.bytes().any(|b| b.is_ascii_digit()) {
            Rule::AddressGlob(host.into())
        } else if syntax == Dialect::NoProxy {
            Rule::NameGlob(HostPattern::glob(host)?)
        } else {
            // Desktop lists keep their own matching against the written host.
            // Narrowing a reversed KDE list would send more traffic direct.
            Rule::Glob(HostPattern::glob(host)?)
        };
        return Some((rule, port));
    }
    let pattern = if matches!(
        syntax,
        Dialect::NoProxy | Dialect::Kde | Dialect::KdeReversed
    ) {
        HostPattern::below(written, true)
    } else {
        HostPattern::exact(written)
    };
    // What is left can still be the short form of an address, such as `10.1`. It more
    // likely means a prefix than 10.0.0.1, so it is skipped, which can be asked about.
    Some((Rule::Host(pattern.filter(HostPattern::is_name)?), port))
}
/// `10.0.0.0/8`, `[2001:db8::]/32` and the macOS short form `169.254/16`.
fn network(address: &str, bits: &str) -> Option<Rule> {
    let mut address = match address.strip_prefix('[') {
        Some(inner) => inner.strip_suffix(']')?,
        None => address,
    }
    .to_string();
    if !address.contains(':') {
        for _ in address.split('.').count()..4 {
            address.push_str(".0");
        }
    }
    let prefix = Prefix::parse(address.parse().ok()?, bits)?;
    Some(Rule::Network(prefix.canonical()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Prefix {
    network: IpAddr,
    bits: u8,
}
impl Prefix {
    pub(crate) fn parse(network: IpAddr, length: &str) -> Option<Self> {
        if !length.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Self::new(network, length.parse().ok()?)
    }
    fn new(network: IpAddr, bits: u8) -> Option<Self> {
        let width = if network.is_ipv4() { 32 } else { 128 };
        (bits <= width).then_some(Self { network, bits })
    }
    /// The network of one address.
    fn only(address: IpAddr) -> Self {
        let network = address.to_canonical();
        let bits = if network.is_ipv4() { 32 } else { 128 };
        Self { network, bits }
    }
    /// Bypass compares the canonical peer. Only a prefix confined to
    /// the mapped range can be converted to an IPv4 network.
    fn canonical(self) -> Self {
        let network = self.network.to_canonical();
        if self.network.is_ipv6() && network.is_ipv4() && self.bits >= 96 {
            let bits = self.bits - 96;
            return Self { network, bits };
        }
        self
    }
    /// Whether the address has no bits set beyond the prefix.
    fn is_base(self) -> bool {
        let bits = u32::from(self.bits);
        match self.network {
            IpAddr::V4(n) => n.to_bits().checked_shl(bits).unwrap_or(0) == 0,
            IpAddr::V6(n) => n.to_bits().checked_shl(bits).unwrap_or(0) == 0,
        }
    }
    /// PAC compares across families using the mapped representation,
    /// including IPv6 networks broader than the mapped range.
    #[cfg(any(feature = "pac", test))]
    pub(crate) fn contains_mapped(self, ip: IpAddr) -> bool {
        self.contains(match (ip, self.network) {
            (IpAddr::V4(v4), IpAddr::V6(_)) => v4.to_ipv6_mapped().into(),
            (_, IpAddr::V4(_)) => ip.to_canonical(),
            _ => ip,
        })
    }
    fn contains(self, address: IpAddr) -> bool {
        let Self { network, bits } = self;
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
}
use crate::glob::glob;
#[cfg(test)]
mod tests {
    use super::*;

    fn hits(list: &str, dialect: Dialect, url: &str) -> bool {
        Bypass::parse(list, dialect).matches(&Target::parse(url).unwrap())
    }
    #[test]
    fn discovery_rejects_malformed_address_rules() {
        for entry in [
            "[2001:db8::/32",
            "2001:db8::]/32",
            "[[2001:db8::]]/32",
            "192.0.2.1%garbage",
            "192.0.2.1%2eexample.com",
        ] {
            let list = Bypass::parse(entry, Dialect::NoProxy);
            for host in ["192.0.2.1", "2001:db8::1"] {
                assert!(
                    !list.matches(&Target::new("https", host, 443).unwrap()),
                    "{entry}"
                );
            }
        }
    }

    #[test]
    fn prefixes_have_checked_widths_and_explicit_family_rules() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        for (network, width) in [(peer, 32), ("::1".parse().unwrap(), 128)] {
            for invalid in ["+1", "-1", "", &(width + 1).to_string()] {
                assert!(Prefix::parse(network, invalid).is_none());
            }
            assert!(Prefix::new(network, width).unwrap().contains(network));
            assert!(Prefix::new(network, 0).unwrap().contains(network));
        }
        for (list, url) in [
            ("0.0.0.0/0", "http://[2001:db8::1]/"),
            ("::/0", "http://192.0.2.1/"),
        ] {
            assert!(!hits(list, Dialect::NoProxy, url));
        }
        for bits in [0, 95, 96, 97, 128] {
            let mapped = "::ffff:192.0.2.1";
            let prefix = Prefix::new(mapped.parse().unwrap(), bits).unwrap();
            assert!(prefix.contains_mapped(peer));
            assert_eq!(
                hits(
                    &format!("{mapped}/{bits}"),
                    Dialect::NoProxy,
                    "http://192.0.2.1/"
                ),
                bits >= 96
            );
        }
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
            ("example.com..", "http://example.com/", false),
            ("*.", "http://anywhere.x/", true),
            // The short form of an address could as well be meant as a prefix.
            ("10.1", "http://10.0.0.1/", false),
            ("a.x, b.x c.x", "http://c.x/", true),
            ("a.x,,  ,b.x", "http://b.x/", true),
            ("", "http://b.x/", false),
            ("*", "http://anywhere.x/", true),
            ("*", "http://192.0.2.1/", true),
            ("a.x,*", "http://b.x/", true),
            ("b\u{fc}cher.example", "http://b\u{fc}cher.example/", true),
            ("a*", "http://alpha/", true),
            ("a*", "http://[abcd::1]/", false),
            ("*?", "http://192.0.2.1/", false),
            ("*?", "http://[::ffff:192.0.2.1]/", false),
            // Ports.
            ("*:80", "http://[abcd::1]/", true),
            ("*:80", "https://[abcd::1]/", false),
            ("http://<local>:81", "ws://printer:81/", true),
            ("<local>:81", "http://printer/", false),
            ("<local>:81", "http://printer.test:81/", false),
            ("<local>:81", "http://[abcd::1]:81/", false),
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
            (WinInet, "192.168.*;http://h.x/", "http://h.x/", true),
            // A scheme is a condition like a port.
            (WinInet, "192.168.*;http://h.x/", "ws://h.x/", true),
            (WinInet, "192.168.*;http://h.x/", "https://h.x/", false),
            (WinInet, "https://*", "https://h.x/", true),
            (WinInet, "https://*", "http://h.x/", false),
            (NoProxy, "imap://h.x:143", "imap://h.x:143/", true),
            (NoProxy, "imap://h.x", "https://h.x/", false),
            (Kde, "http://10.0.0.0/8", "http://10.1.1.1/", true),
            (Kde, "http://10.0.0.0/8", "https://10.1.1.1/", false),
            (NoProxy, "a b://h.x", "https://h.x/", false),
            // The wildcard of Windows and macOS leaves out the domain itself.
            (WinInet, "*.corp.x", "http://a.b.corp.x/", true),
            (WinInet, "*.corp.x", "http://corp.x/", false),
            (MacOs, "*.corp.x", "http://a.b.corp.x/", true),
            (MacOs, "*.corp.x", "http://corp.x/", false),
            (MacOs, ".corp.x", "http://a.b.corp.x/", true),
            (MacOs, ".corp.x", "http://corp.x/", false),
            (WinInet, "w?w.x", "http://wow.x/", true),
            (MacOs, "169.254/16", "http://169.254.1.1/", true),
            (Kde, "a.x", "http://b.a.x/", true),
            (KdeReversed, "a.x", "http://b.a.x/", false),
            (KdeReversed, "a.x", "http://other.x/", true),
            (KdeReversed, "a*", "http://[abcd::1]/", false),
            (KdeReversed, "a.x", "http://localhost/", true),
        ] {
            assert_eq!(
                hits(list, dialect, url),
                expected,
                "{dialect:?} {list} {url}"
            );
        }
    }
    /// Every form that GLib documents for `ignore-hosts`.
    #[test]
    fn gsettings_forms() {
        for (entry, inside, outside) in [
            (
                "example.com",
                &["http://example.com/", "http://a.b.example.com:81/"][..],
                &["http://notexample.com/", "http://example.com.x/"][..],
            ),
            (
                ".example.com",
                &["http://example.com/", "http://a.b.example.com/"],
                &["http://notexample.com/"],
            ),
            (
                "*.example.com",
                &["http://example.com/", "http://a.b.example.com/"],
                &["http://notexample.com/"],
            ),
            (
                "EXAMPLE.com",
                &["http://example.COM/", "http://a.Example.com/"],
                &[],
            ),
            // The same name with and without the root dot, and in both spellings.
            ("example.com.", &["http://example.com/"], &[]),
            ("example.com", &["http://example.com./"], &[]),
            ("bl\u{e5}.x", &["http://a.xn--bl-zia.x/"], &[]),
            (
                "example.com:8080",
                &["http://example.com:8080/", "http://a.example.com:8080/"],
                &["http://example.com/"],
            ),
            (
                "*.example.com:80",
                &["http://example.com/", "http://a.example.com:80/"],
                &["https://example.com/"],
            ),
            (
                "192.0.2.1",
                &["http://192.0.2.1/", "https://192.0.2.1:81/"],
                &["http://192.0.2.10/", "http://1.192.0.2.1.x/"],
            ),
            (
                "192.0.2.1:81",
                &["http://192.0.2.1:81/"],
                &["http://192.0.2.1/"],
            ),
            (
                "2001:DB8::1",
                &["http://[2001:db8:0::1]/", "http://[2001:db8::1]:81/"],
                &["http://[2001:db8::2]/"],
            ),
            (
                "[2001:db8::1]:443",
                &["https://[2001:db8::1]/"],
                &["http://[2001:db8::1]/"],
            ),
            // An address as a whole, and no port.
            (
                "2001:db8::1:443",
                &["http://[2001:db8::1:443]/"],
                &["https://[2001:db8::1]/"],
            ),
            (
                "10.0.0.0/8",
                &["http://10.255.1.2:81/"],
                &["http://11.0.0.1/", "http://10.x/"],
            ),
            (
                "10.32.0.0/11",
                &["http://10.63.0.1/"],
                &["http://10.64.0.1/"],
            ),
            ("192.0.2.1/32", &["http://192.0.2.1/"], &[]),
            (
                "0.0.0.0/0",
                &["http://192.0.2.1/"],
                &["http://[2001:db8::1]/", "http://a.x/"],
            ),
            (
                "fe80::/10",
                &["http://[febf::1]/"],
                &["http://[fec0::1]/", "http://192.0.2.1/"],
            ),
        ] {
            let list = Bypass::from_entries([entry], Dialect::GSettings);
            assert!(list.skipped().is_empty(), "{entry}");
            for (urls, expected) in [(inside, true), (outside, false)] {
                for url in urls {
                    let target = Target::parse(url).unwrap();
                    assert_eq!(list.matches(&target), expected, "{entry} {url}");
                }
            }
        }
    }
    /// What is no form of GLib's is skipped alone, and its hosts use the proxy.
    #[test]
    fn gsettings_skips_what_glib_does_not_read() {
        use BypassProblem::*;
        for (entry, reason, url) in [
            // No wildcards but a leading `*.`, and none of the words of other lists.
            ("*", HostOrPort, "http://a.x/"),
            ("*:80", HostOrPort, "http://a.x/"),
            ("*.", HostOrPort, "http://a.x/"),
            (".", HostOrPort, "http://a.x/"),
            ("pc?.x", HostOrPort, "http://pc1.x/"),
            ("*pc.x", HostOrPort, "http://apc.x/"),
            ("*.*.x", HostOrPort, "http://a.b.x/"),
            ("192.168.*", HostOrPort, "http://192.168.1.1/"),
            ("<local>", HostOrPort, "http://printer/"),
            ("..a.x", HostOrPort, "http://b.a.x/"),
            ("a.x b.x", HostOrPort, "http://b.x/"),
            ("http://a.x", Scheme, "http://a.x/"),
            // Brackets without a port, or around anything but IPv6.
            ("[2001:db8::1]", HostOrPort, "http://[2001:db8::1]/"),
            ("[2001:db8::1", HostOrPort, "http://[2001:db8::1]/"),
            ("[a.x]:80", HostOrPort, "http://a.x/"),
            // Networks.
            ("10.1.2.3/8", Network, "http://10.1.2.3/"),
            ("2001:db8::1/32", Network, "http://[2001:db8::1]/"),
            ("10/8", Network, "http://10.1.2.3/"),
            ("10.0.0.0/33", Network, "http://10.0.0.0/"),
            ("10.0.0.0/", Network, "http://10.0.0.0/"),
            ("10.0.0.0/8:80", Network, "http://10.1.2.3/"),
            ("[2001:db8::]/32", Network, "http://[2001:db8::1]/"),
            // GLib takes these for more than they say.
            ("10.1", HostOrPort, "http://192.168.10.1/"),
            ("*.10.1", HostOrPort, "http://192.168.10.1/"),
            ("a.x:0", HostOrPort, "http://a.x/"),
            ("a.x:", HostOrPort, "http://a.x/"),
            ("a.x:65616", HostOrPort, "http://a.x/"),
            ("a.x:http", HostOrPort, "http://a.x/"),
        ] {
            let list = Bypass::from_entries(["one.test", entry, "two.test"], Dialect::GSettings);
            let skipped: Vec<_> = (list.skipped().iter())
                .map(|e| (e.index.get(), e.text(), e.reason))
                .collect();
            assert_eq!(skipped, [(1, entry, reason)]);
            for (url, expected) in [
                (url, false),
                ("http://one.test/", true),
                ("http://a.two.test/", true),
            ] {
                let target = Target::parse(url).unwrap();
                assert_eq!(list.matches(&target), expected, "{entry} {url}");
            }
        }
    }
    #[test]
    fn unreadable_entries_are_reported() {
        let list = Bypass::parse("ok.x,[bad,10.0.0.0/99,h:port,<subnet>", Dialect::NoProxy);
        assert_eq!(
            list.skipped()
                .iter()
                .map(SkippedBypass::text)
                .collect::<Vec<_>>(),
            ["[bad", "10.0.0.0/99", "h:port", "<subnet>"]
        );
        // Empty entries do not count, and those that are no rule do.
        let list = Bypass::parse(",ok.x, <-loopback> ,, [bad;h:port", Dialect::NoProxy);
        assert_eq!(
            list.skipped()
                .iter()
                .map(|e| e.index.get())
                .collect::<Vec<_>>(),
            [2]
        );
        let list = Bypass::parse(";a.x;;[bad; b.x;h:port", Dialect::WinInet);
        assert_eq!(
            list.skipped()
                .iter()
                .map(|e| e.index.get())
                .collect::<Vec<_>>(),
            [1, 3]
        );
    }
    /// A reversed list names the hosts that have to use the proxy. One that is
    /// lost must not take its host past it.
    #[test]
    fn an_unreadable_entry_of_a_reversed_list_bypasses_nobody() {
        let target = Target::parse("http://10.1.1.1/").unwrap();
        let list = |text| Bypass::parse(text, Dialect::KdeReversed);
        assert!(list("a.x").matches(&target));
        assert!(!list("a.x,10.0.0.0/8").matches(&target));
        let lost = list("a.x,10.0.0.0/99");
        assert_eq!(lost.skipped()[0].text(), "10.0.0.0/99");
        assert_eq!(lost.skipped()[0].reason, BypassProblem::Network);
        assert!(!format!("{:?}", lost.skipped()).contains("10.0.0.0"));
        assert!(!lost.matches(&target));
    }
    #[test]
    fn wildcard_names_use_the_same_ascii_labels_as_targets() {
        let target = Target::parse("http://pc1.blå.office/").unwrap();
        for dialect in [Dialect::NoProxy, Dialect::WinInet, Dialect::KdeReversed] {
            let list = Bypass::parse("pc?.blå.office", dialect);
            assert!(list.skipped().is_empty());
            assert_eq!(list.matches(&target), dialect != Dialect::KdeReversed);
            let lost = Bypass::parse("pø?.blå.office", dialect);
            assert_eq!(lost.skipped()[0].text(), "pø?.blå.office");
            assert!(!lost.matches(&target));
        }
        let other = Target::parse("http://elsewhere.test/").unwrap();
        assert!(Bypass::parse("pc?.blå.office", Dialect::KdeReversed).matches(&other));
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
            proptest::prop_assert_eq!(Prefix::new(n.into(), bits).unwrap().contains(a.into()), model);
        }
        #[test]
        fn cidr6_agrees_with_a_single_flipped_bit(n: u128, flip in 0u32..128, bits in 0u8..=128) {
            let a = n ^ (1 << (127 - flip));
            let (n, a) = (std::net::Ipv6Addr::from(n), std::net::Ipv6Addr::from(a));
            proptest::prop_assert_eq!(Prefix::new(n.into(), bits).unwrap().contains(a.into()), flip >= u32::from(bits));
        }
    }
}
