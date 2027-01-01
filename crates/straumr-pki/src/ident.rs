//! Reference identities shared by certificate issuance and TLS verification.
use alloc::string::String;
use core::net::IpAddr;

/// A validated TLS reference identity, independent of URL and SNI syntax.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum ReferenceName {
    /// A literal address, matched only against an iPAddress SAN.
    Ip(IpAddr),
    /// A normalized DNS name, also suitable for SNI.
    Dns(DnsName),
}

impl core::fmt::Debug for ReferenceName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Ip(_) => "Ip(..)",
            Self::Dns(_) => "Dns(..)",
        })
    }
}

/// An ASCII DNS reference name with no trailing root dot.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct DnsName(String);

impl core::fmt::Debug for DnsName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DnsName(..)")
    }
}

impl DnsName {
    /// The name as sent in the ClientHello.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<DnsName> for String {
    fn from(name: DnsName) -> String {
        name.0
    }
}

impl core::fmt::Display for ReferenceName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Dns(name) => f.write_str(name.as_str()),
        }
    }
}

/// Why a reference identity could not be prepared. No input is retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReferenceNameError {
    /// Empty input or the DNS root alone.
    Empty,
    /// UTS 46 conversion or DNS validation failed.
    InvalidDns,
    /// An address-like spelling that is not a strict IP literal.
    AmbiguousAddress,
}

impl core::fmt::Display for ReferenceNameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty TLS server name",
            Self::InvalidDns => "invalid TLS DNS name",
            Self::AmbiguousAddress => "ambiguous TLS address spelling",
        })
    }
}

impl core::error::Error for ReferenceNameError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for ReferenceNameError {}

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

    /// Parse a DNS name or unbracketed IP address. Ambiguous numeric
    /// spellings cannot fall back to DNS.
    ///
    /// A DNS name is mapped by UTS 46 to labels of ASCII letters, digits, `-` and
    /// `_`. The underscore is in no valid host name (RFC 1123), but
    /// internal networks have such servers. It is compared like any other character, and
    /// a wildcard covers it.
    pub fn parse(host: &str) -> Result<Self, ReferenceNameError> {
        use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
        /// `AsciiDenyList::STD3` without the underscore.
        const DENIED: AsciiDenyList = AsciiDenyList::new(true, "!\"#$%&'()*+,/:;<=>?@[\\]^`{|}~");
        if matches!(host, "" | ".") {
            return Err(ReferenceNameError::Empty);
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Self::Ip(ip));
        }
        if host.contains(':') {
            return Err(ReferenceNameError::AmbiguousAddress);
        }
        let ascii = Uts46::new()
            .to_ascii(
                host.as_bytes(),
                DENIED,
                Hyphens::CheckFirstLast,
                DnsLength::VerifyAllowRootDot,
            )
            .map_err(|_| ReferenceNameError::InvalidDns)?;
        let name = strip_trailing_dot(&ascii);
        if name.is_empty() {
            return Err(ReferenceNameError::Empty);
        }
        if looks_like_ip_literal(name) {
            return Err(ReferenceNameError::AmbiguousAddress);
        }
        Ok(Self::Dns(DnsName(name.into())))
    }
}

/// Strips a single trailing dot from a DNS name, if present.
///
/// `host.example.com.` and `host.example.com` denote the same name (the
/// trailing dot just makes the FQDN explicit). Both the reference identifier a
/// caller passes to hostname verification and the names inside a certificate
/// (SAN dNSName entries, nameConstraints bases) may carry it, so every DNS
/// comparison in this module normalizes it away first. Without that, a leaf
/// whose SAN reads `secure.example.com.` escaped an `excluded` name constraint
/// on `secure.example.com` while still matching a hostname check for
/// `secure.example.com.`. A bare `"."` (the root) is left alone - stripping it
/// would produce the empty name.
pub(crate) fn strip_trailing_dot(name: &str) -> &str {
    match name.strip_suffix('.') {
        Some(stripped) if !stripped.is_empty() => stripped,
        _ => name,
    }
}

/// True if `s` is shaped like an IP literal: any string containing a colon
/// (IPv6 in any form), or one whose last label (after a single trailing dot)
/// is all decimal digits or `0x`/`0X` followed by hex digits. The latter
/// covers every form libc's `inet_aton` (and so `getaddrinfo`, `ping`,
/// `curl`, ...) resolves as an IPv4 address without DNS: the dotted quad,
/// but also `10.1`, `2130706433`, `0x7f.1` and octal `010.0.0.1`. A strict
/// dotted-quad test missed those, so such a dNSName SAN reached an IP while
/// dodging iPAddress name constraints. No real top-level domain is
/// all-numeric (RFC 3696 §2), so names such as `1password.com` or
/// `123.example` are unaffected. Used at parse time (dNSName entries that
/// look like IPs are rejected outright) and by the hostname matcher (an
/// IP-shaped host or pattern matches no dNSName).
pub(crate) fn looks_like_ip_literal(s: &str) -> bool {
    if s.bytes().any(|b| b == b':') {
        return true;
    }
    let s = strip_trailing_dot(s);
    let last = s.rsplit('.').next().unwrap_or(s);
    if last.is_empty() {
        return false;
    }
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    match last.strip_prefix("0x").or_else(|| last.strip_prefix("0X")) {
        Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => false,
    }
}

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

fn label_byte(b: u8) -> bool {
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
pub(crate) struct Mailbox<'a> {
    pub(crate) local: &'a str,
    pub(crate) host: ComparableHost<'a>,
}
impl<'a> Mailbox<'a> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn distinct_refusals_retain_no_name() {
        use ReferenceNameError::*;
        for (input, reason) in [
            ("", Empty),
            (".", Empty),
            ("a..b", InvalidDns),
            ("010.0.0.1", AmbiguousAddress),
            ("[::1]", AmbiguousAddress),
        ] {
            assert_eq!(ReferenceName::parse(input), Err(reason));
        }
        assert!(!is_plain_host("."));
        assert!(has_empty_dns_label("."));
        assert!(is_plain_host("-a.example"));
        assert_eq!(ReferenceName::parse("-a.example"), Err(InvalidDns));
    }

    #[test]
    fn a_label_has_letters_digits_hyphens_and_underscores() {
        for byte in 0..=0x7f_u8 {
            let c = char::from(byte);
            let parsed = ReferenceName::parse(&alloc::format!("a{c}b.example"));
            assert_eq!(
                is_plain_host(&alloc::format!("a{c}b.example")),
                label_byte(byte) || c == '.'
            );
            let expected = (label_byte(byte) || c == '.')
                .then(|| alloc::format!("a{}b.example", c.to_ascii_lowercase()));
            assert_eq!(parsed.ok().map(|name| name.to_string()), expected, "{c:?}");
        }
        for (host, expected) in [
            ("_a.example", Some("_a.example")),
            ("a_.example", Some("a_.example")),
            ("_.example", Some("_.example")),
            ("Mail_Internal", Some("mail_internal")),
            ("a_b.example.", Some("a_b.example")),
            // As other fullwidth characters, a fullwidth low line is mapped.
            ("a\u{ff3f}b.example", Some("a_b.example")),
            ("-a.example", None),
            ("a-.example", None),
            ("a_b..example", None),
            ("a_b.127.1", None),
            ("a_b.0x7f", None),
        ] {
            let parsed = ReferenceName::parse(host).ok().map(|name| name.to_string());
            assert_eq!(parsed.as_deref(), expected, "{host}");
        }
    }

    #[test]
    fn debug_omits_payloads() {
        for host in ["private.example", "192.0.2.34"] {
            let name = ReferenceName::parse(host).unwrap();
            assert!(!alloc::format!("{name:?} {name:#?}").contains(host));
        }
    }
}
