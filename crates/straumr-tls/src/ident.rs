//! Reference identities shared by certificate issuance and TLS verification.
use alloc::string::String;
use core::net::IpAddr;

/// A validated TLS reference identity, independent of URL and SNI syntax.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ReferenceName {
    /// A literal address, matched only against an iPAddress SAN.
    Ip(IpAddr),
    /// A normalized DNS name, also suitable for SNI.
    Dns(DnsName),
}

/// An ASCII DNS reference name with no trailing root dot.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DnsName(String);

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

impl ReferenceName {
    /// Parse a DNS name or unbracketed IP address. Ambiguous numeric
    /// spellings cannot fall back to DNS.
    pub fn parse(host: &str) -> Option<Self> {
        use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(Self::Ip(ip));
        }
        let ascii = Uts46::new()
            .to_ascii(
                host.as_bytes(),
                AsciiDenyList::STD3,
                Hyphens::CheckFirstLast,
                DnsLength::VerifyAllowRootDot,
            )
            .ok()?;
        let name = strip_trailing_dot(&ascii);
        if name.is_empty() || looks_like_ip_literal(name) {
            return None;
        }
        Some(Self::Dns(DnsName(name.into())))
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
    let s = s.strip_suffix('.').unwrap_or(s);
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
    let s = s.strip_suffix('.').unwrap_or(s);
    s.split('.').any(str::is_empty)
}

/// True if `s` can be compared with a host name as it stands: labels of ASCII
/// letters, digits, `-` and `_`, none of them empty. Anything else (`%2e`, a
/// wildcard, a URL, a letter outside ASCII) may denote a host that a comparison
/// of the text does not find. A trailing dot is for the caller to strip.
pub(crate) fn is_plain_host(s: &str) -> bool {
    s.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}
