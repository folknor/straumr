//! Which targets skip the proxy, in the syntax of each settings source.
use crate::host::HostPattern;
use crate::{
    Target, TargetScheme,
    host::{loopback, split_port},
};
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
    /// `ignore-hosts`, which GNOME and MATE share.
    GSettings,
    /// `NoProxyFor`. A bare name covers its subdomains.
    Kde,
    /// `NoProxyFor` listing the hosts that do use the proxy.
    KdeReversed,
}

#[derive(Clone, Copy)]
struct Syntax {
    separator: char,
    reversed: bool,
    apex: bool,
    subdomains: bool,
    local_port: bool,
    name_globs_only: bool,
}
impl Dialect {
    fn syntax(self) -> Syntax {
        match self {
            Self::NoProxy => Syntax {
                separator: ',',
                reversed: false,
                apex: true,
                subdomains: true,
                local_port: true,
                name_globs_only: true,
            },
            Self::WinInet | Self::MacOs => Syntax {
                separator: if self == Self::WinInet { ';' } else { ',' },
                reversed: false,
                apex: false,
                subdomains: false,
                local_port: false,
                name_globs_only: false,
            },
            Self::GSettings => Syntax {
                separator: ',',
                reversed: false,
                apex: true,
                subdomains: false,
                local_port: false,
                name_globs_only: false,
            },
            Self::Kde | Self::KdeReversed => Syntax {
                separator: ',',
                reversed: self == Self::KdeReversed,
                apex: true,
                subdomains: true,
                local_port: false,
                name_globs_only: false,
            },
        }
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
    pub index: usize,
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
    pub fn parse(text: &str, dialect: Dialect) -> Self {
        let comma = dialect.syntax().separator;
        Self::from_entries(
            text.split(|c: char| c == comma || c.is_whitespace()),
            dialect,
        )
    }
    pub fn from_entries<'a>(entries: impl IntoIterator<Item = &'a str>, dialect: Dialect) -> Self {
        Self::native(
            entries
                .into_iter()
                .filter(|s| !s.trim().is_empty())
                .map(Some),
            dialect,
        )
    }
    pub(crate) fn native<'a>(
        entries: impl IntoIterator<Item = Option<&'a str>>,
        dialect: Dialect,
    ) -> Self {
        let syntax = dialect.syntax();
        let mut list = Self {
            reversed: syntax.reversed,
            ..Self::default()
        };
        for (index, entry) in entries.into_iter().enumerate() {
            let Some(entry) = entry.map(str::trim) else {
                list.skipped.push(SkippedBypass {
                    index,
                    reason: BypassProblem::Unreadable,
                    text: String::new(),
                });
                continue;
            };
            if entry.is_empty() {
                continue;
            }
            if entry.eq_ignore_ascii_case("<-loopback>") {
                list.remove_loopback = true;
            } else {
                match parse(entry, syntax) {
                    Ok(rule) => list.rules.push(rule),
                    Err(reason) => list.skipped.push(SkippedBypass {
                        index,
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
    pub(crate) fn report_skipped(&self, list: straumr_diagnostics::ProxyBypassList) {
        for event in self.skip_events(list) {
            straumr_diagnostics::report!(event);
        }
    }
    pub(crate) fn skip_events(
        &self,
        list: straumr_diagnostics::ProxyBypassList,
    ) -> impl Iterator<Item = straumr_diagnostics::Event> {
        self.skipped.iter().map(
            move |entry| straumr_diagnostics::Event::ProxyBypassEntrySkipped {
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
            && loopback(&target.host).is_some()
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
fn parse(entry: &str, syntax: Syntax) -> Result<Entry, BypassProblem> {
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
fn parse_place(entry: &str, syntax: Syntax) -> Option<(Rule, Option<u16>)> {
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
        "<local>" if port.is_none() || syntax.local_port => {
            return Some((Rule::Local, port));
        }
        _ => {}
    }
    let literal = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        let ip = ip.to_canonical();
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        return Some((Rule::Network(Prefix { network: ip, bits }), port));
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
        let apex = syntax.apex;
        return Some((Rule::Host(HostPattern::below(name, apex)?), port));
    }
    if host.contains(['*', '?']) {
        let numeric = host
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'*' | b'?'));
        let rule = if numeric && host.bytes().any(|b| b.is_ascii_digit()) {
            Rule::AddressGlob(host.into())
        } else if syntax.name_globs_only {
            Rule::NameGlob(host.into())
        } else {
            // Desktop lists keep their own matching against the written host.
            // Narrowing a reversed KDE list would send more traffic direct.
            Rule::Glob(host.into())
        };
        return Some((rule, port));
    }
    let pattern = if syntax.subdomains {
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
    let address: IpAddr = address.parse().ok()?;
    let mut prefix = Prefix::parse(address, bits)?;
    // Bypass compares the canonical peer. Only a prefix confined to
    // the mapped range can be converted to an IPv4 network.
    if address.is_ipv6() && address.to_canonical().is_ipv4() && prefix.bits >= 96 {
        prefix.network = address.to_canonical();
        prefix.bits -= 96;
    }
    Some(Rule::Network(prefix))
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
/// `*` and `?` wildcards, for patterns the operator wrote.
pub(crate) fn glob(pattern: &str, text: &str) -> bool {
    let mut steps = u64::MAX;
    glob_within(pattern, text, &mut Meter::new(&mut steps, || false)).unwrap_or(false)
}

/// What a glob may spend. One unit is a byte of text a search may cover or
/// a byte of pattern compared. Work is charged before it runs. `expired` is
/// asked whenever the units charged since it was last asked reach
/// [`crate::tuning::GLOB_POLL`], refunds not counted, and once more before an answer if
/// any were charged: a deadline ends a match still within its units, and a
/// match that finished after the deadline does not answer. Between asks one
/// search window runs, at most `max(64 KiB, 2 x segment)` bytes.
pub(crate) struct Meter<'a, F> {
    steps: &'a mut u64,
    expired: F,
    /// Units charged since `expired` was last asked.
    unasked: u64,
}
impl<'a, F: Fn() -> bool> Meter<'a, F> {
    pub(crate) fn new(steps: &'a mut u64, expired: F) -> Self {
        Self {
            steps,
            expired,
            unasked: 0,
        }
    }
    /// None when the units or the time ran out.
    fn charge(&mut self, units: usize) -> Option<()> {
        let units = u64::try_from(units).ok()?;
        *self.steps = self.steps.checked_sub(units)?;
        self.unasked = self.unasked.saturating_add(units);
        if self.unasked >= crate::tuning::GLOB_POLL {
            self.ask()?;
        }
        Some(())
    }
    /// None once the deadline has passed.
    fn ask(&mut self) -> Option<()> {
        self.unasked = 0;
        (!(self.expired)()).then_some(())
    }
    /// The answer, unless the deadline passed during work not yet asked about.
    fn answer(&mut self, answer: bool) -> Option<bool> {
        if self.unasked > 0 {
            self.ask()?;
        }
        Some(answer)
    }
    /// Give back units charged ahead for work that was not done.
    fn refund(&mut self, units: usize) {
        let units = u64::try_from(units).unwrap_or(u64::MAX);
        *self.steps = self.steps.saturating_add(units);
    }
}

/// `*` any run of characters and `?` exactly one character, line terminators
/// included; everything else is literal and case-sensitive, and the whole
/// text must match. None means the meter ran out, which is never a false.
///
/// Leftmost placement of each star-separated segment is exact: every
/// occurrence of a segment spans the same number of characters, so placing
/// one earlier never takes a place a later segment could use. The first and
/// last segments are anchored, the last reserved before the middle is
/// searched, so `a*a` does not match `a` twice over. A literal segment is
/// found by substring search, linear in the text, so the common patterns
/// cost what they scan however the text is padded; only a segment holding
/// `?` is tried at each position, up to segment x text comparisons, which
/// the meter bounds.
pub(crate) fn glob_within(
    pattern: &str,
    text: &str,
    meter: &mut Meter<'_, impl Fn() -> bool>,
) -> Option<bool> {
    let answer = placed(pattern, text, meter)?;
    meter.answer(answer)
}

fn placed(pattern: &str, text: &str, meter: &mut Meter<'_, impl Fn() -> bool>) -> Option<bool> {
    meter.charge(pattern.len())?;
    let mut segments = pattern.split('*');
    let first = segments.next().unwrap_or_default();
    let Some(last) = segments.next_back() else {
        return Some(match_at(text, 0, text.len(), first, meter)? == Some(text.len()));
    };
    let Some(low) = match_at(text, 0, text.len(), first, meter)? else {
        return Some(false);
    };
    let length = last.chars().count();
    meter.charge(length)?;
    let high = match length {
        0 => text.len(),
        n => match text[low..].char_indices().rev().nth(n - 1) {
            Some((at, _)) => low + at,
            None => return Some(false),
        },
    };
    if match_at(text, high, text.len(), last, meter)? != Some(text.len()) {
        return Some(false);
    }
    let mut at = low;
    for segment in segments.filter(|s| !s.is_empty()) {
        let found = if segment.contains('?') {
            find_wild(text, at, high, segment, meter)?
        } else {
            find_literal(text, at, high, segment, meter)?
        };
        match found {
            Some(end) => at = end,
            None => return Some(false),
        }
    }
    Some(true)
}

/// Where `segment` ends if it matches `text` from byte `at` without passing
/// byte `end`.
fn match_at(
    text: &str,
    at: usize,
    end: usize,
    segment: &str,
    meter: &mut Meter<'_, impl Fn() -> bool>,
) -> Option<Option<usize>> {
    let rest = &text[at..end];
    if !segment.contains('?') {
        meter.charge(segment.len())?;
        return Some(rest.starts_with(segment).then_some(at + segment.len()));
    }
    // Literal runs compared whole, `?` stepping over one character.
    // Charged whole, given back for what a mismatch left unread.
    meter.charge(segment.len())?;
    let mut rest = rest;
    let mut read = 0;
    for (index, run) in segment.split('?').enumerate() {
        if index > 0 {
            let mut chars = rest.chars();
            if chars.next().is_none() {
                meter.refund(segment.len() - read);
                return Some(None);
            }
            rest = chars.as_str();
            read += 1;
        }
        // The run was compared, matched or not: only what follows it is
        // given back.
        read += run.len();
        if !rest.starts_with(run) {
            meter.refund(segment.len() - read);
            return Some(None);
        }
        rest = &rest[run.len()..];
    }
    Some(Some(end - rest.len()))
}

/// The end of the leftmost `segment`, which holds no `?`, in
/// `text[at..end]`. Searched in windows, each charged before it runs, so a
/// search never starts what the meter cannot pay for, and a find gives back
/// the window past its match: the charge is the extent searched, the needle
/// included. Windows start small and double on each miss, so an early match
/// needs little in reserve however long the text. They overlap by one byte
/// short of the segment, so no match straddles a cut unseen.
fn find_literal(
    text: &str,
    mut at: usize,
    end: usize,
    segment: &str,
    meter: &mut Meter<'_, impl Fn() -> bool>,
) -> Option<Option<usize>> {
    use crate::tuning::{GLOB_FIRST, GLOB_WIDEST};
    let length = segment.len();
    let widest = GLOB_WIDEST.max(2 * length);
    let mut width = GLOB_FIRST.max(2 * length);
    loop {
        if end - at < length {
            return Some(None);
        }
        let mut stop = at.saturating_add(width).min(end);
        while !text.is_char_boundary(stop) {
            stop -= 1;
        }
        let charged = stop - at + length;
        meter.charge(charged)?;
        if let Some(offset) = text[at..stop].find(segment) {
            let found = at + offset + length;
            meter.refund(stop - found);
            return Some(Some(found));
        }
        if stop == end {
            return Some(None);
        }
        // Every start before this was searched: a match there would have
        // ended by `stop`. A literal match starts on a char boundary.
        at = stop + 1 - length;
        while !text.is_char_boundary(at) {
            at += 1;
        }
        width = widest.min(2 * width);
    }
}

/// The end of the leftmost `segment`, which holds a `?`, in `text[at..end]`.
fn find_wild(
    text: &str,
    at: usize,
    end: usize,
    segment: &str,
    meter: &mut Meter<'_, impl Fn() -> bool>,
) -> Option<Option<usize>> {
    for (offset, _) in text[at..end].char_indices() {
        meter.charge(1)?;
        if let Some(found) = match_at(text, at + offset, end, segment, meter)? {
            return Some(Some(found));
        }
    }
    Some(None)
}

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
            (GSettings, "*.corp.x", "http://corp.x/", true),
            (WinInet, "w?w.x", "http://wow.x/", true),
            (GSettings, "a.x", "http://b.a.x/", false),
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
            list.skipped().iter().map(|e| e.index).collect::<Vec<_>>(),
            [2]
        );
        let list = Bypass::parse(";a.x;;[bad; b.x;h:port", Dialect::WinInet);
        assert_eq!(
            list.skipped().iter().map(|e| e.index).collect::<Vec<_>>(),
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
        #[test]
        fn glob_agrees_with_the_backtracking_oracle(
            pattern in "[ab*?é\n]{0,12}",
            text in "[abé\n*?]{0,24}",
        ) {
            proptest::prop_assert_eq!(glob(&pattern, &text), oracle(&pattern, &text));
        }
    }

    /// The matcher this one replaced, kept as the oracle: backtracking to
    /// the last star, no budget. Adapted from rama-pac's `glob_match` under
    /// MIT. See NOTICE.
    fn oracle(pattern: &str, text: &str) -> bool {
        let (mut p, mut t) = (0, 0);
        let mut star: Option<(usize, usize)> = None;
        while t < text.len() {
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
                    let Some((at, from)) = star else {
                        return false;
                    };
                    let Some(swallow) = text[from..].chars().next() else {
                        return false;
                    };
                    p = at + 1;
                    t = from + swallow.len_utf8();
                    star = Some((at, t));
                }
            }
        }
        pattern[p..].chars().all(|c| c == '*')
    }

    fn metered(pattern: &str, text: &str, steps: u64) -> (Option<bool>, u64) {
        let mut left = steps;
        let answer = glob_within(pattern, text, &mut Meter::new(&mut left, || false));
        (answer, steps - left)
    }

    #[test]
    fn glob_edges() {
        for (pattern, text, expected) in [
            ("", "", true),
            ("", "a", false),
            ("*", "", true),
            ("**", "abc", true),
            ("a*a", "a", false),
            ("a*a", "aa", true),
            ("*é", "éé", true),
            ("?", "é", true),
            ("??", "é", false),
            ("a?c", "a\nc", true),
            ("*.Example.com", "www.example.com", false),
            ("*b*", "aaa", false),
            ("a*b*c", "aXbYc", true),
            ("a*b*c", "aXcYb", false),
            // A four-byte character among the ones `?` steps over.
            ("a*?é??", "a\né\u{1F642}b", true),
            ("a*?é??", "aé\u{1F642}b", false),
            ("??", "\u{1F642}é", true),
            ("?*?", "é", false),
        ] {
            assert_eq!(glob(pattern, text), expected, "{pattern:?} {text:?}");
            assert_eq!(oracle(pattern, text), expected, "{pattern:?} {text:?}");
        }
    }

    /// Across the 64 KiB window cuts: a match that straddles one, and a
    /// multibyte character sitting on one.
    #[test]
    fn literal_search_sees_across_window_cuts() {
        for pad in [65_530, 65_533, 65_535, 65_536, 131_070] {
            let mut text = "a".repeat(pad);
            text.push_str("éxyz");
            text.push_str(&"a".repeat(10));
            assert!(glob("*éxyz*", &text), "{pad}");
            assert!(glob("*xyz*", &text), "{pad}");
            assert!(!glob("*éxyq*", &text), "{pad}");
        }
        let text = "é".repeat(100_000) + "b";
        assert!(glob("*éb*", &text));
        assert!(!glob("*bé*", &text));
        // A needle wide enough to set the window, across the first cut.
        let needle = "x".repeat(40_000) + "y";
        let text = "a".repeat(60_000) + &needle + "aaaa";
        assert!(glob(&format!("*{needle}*"), &text));
        assert!(!glob(&format!("*{needle}y*"), &text));
    }

    /// An early match needs little in reserve, however long the text.
    #[test]
    fn an_easy_match_does_not_need_the_whole_window() {
        let text = "b".to_owned() + &"a".repeat(1_000_000);
        assert_eq!(metered("*b*", &text, 1_000).0, Some(true));
        assert_eq!(metered("a*b*", &text, 1_000).0, Some(false));
    }

    /// A run of a `?` segment that fails is paid for: each place it is tried
    /// at costs the run, or a long run after a `?` would search for free.
    #[test]
    fn a_failing_run_is_charged() {
        let text = "a".repeat(2_000_000);
        let pattern = format!("*?{}b*", "a".repeat(50_000));
        assert_eq!(metered(&pattern, &text, 10_000_000).0, None);
    }

    /// Literal segments cost what they scan: padding the text cannot make an
    /// easy match spend the budget, and a hard literal answer is exact.
    #[test]
    fn literal_globs_are_linear() {
        let text = "a".repeat(100_000);
        let pattern = "*a".repeat(800) + "*";
        let (answer, spent) = metered(&pattern, &text, 50_000_000);
        assert_eq!(answer, Some(true));
        assert!(spent < 10_000, "{spent}");

        let text = "a".repeat(7_000_000);
        for pattern in [
            format!("*{}b", "a".repeat(900_000)),
            format!("*{}b*", "a".repeat(900_000)),
            format!("*{}b*", "a".repeat(9)),
        ] {
            let (answer, spent) = metered(&pattern, &text, 50_000_000);
            assert_eq!(answer, Some(false));
            assert!(spent < 4 * 7_000_000, "{spent}");
        }
    }

    /// A segment with `?` is tried at each place, and the meter bounds it:
    /// running out is None, never false.
    #[test]
    fn wild_segments_run_out_instead_of_answering() {
        let text = "a".repeat(10_000);
        let pattern = format!("*{}?b*", "a".repeat(1_000));
        assert_eq!(metered(&pattern, &text, 1_000_000).0, None);
        assert_eq!(metered(&pattern, &text, u64::MAX).0, Some(false));
    }

    /// The deadline ends a match still within its units.
    #[test]
    fn the_deadline_ends_a_running_match() {
        let asked = std::cell::Cell::new(0);
        let expired = || {
            asked.set(asked.get() + 1);
            asked.get() > 2
        };
        let text = "a".repeat(10_000_000);
        let mut steps = u64::MAX;
        let answer = glob_within("*b*", &text, &mut Meter::new(&mut steps, expired));
        assert_eq!(answer, None);
        assert_eq!(asked.get(), 3);
    }
}
