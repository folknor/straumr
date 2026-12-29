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

impl core::error::Error for ReferenceNameError where Self: Send + Sync + 'static {}

impl ReferenceName {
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
pub(crate) fn is_plain_host(s: &str) -> bool {
    ComparableHost::parse(s).is_some()
}

/// ASCII labels ready for literal comparison. This makes no claim about
/// DNS lengths or hyphens at label boundaries, unlike a reference name.
#[derive(Clone, Copy)]
pub(crate) struct ComparableHost<'a>(pub(crate) &'a str);

impl<'a> ComparableHost<'a> {
    pub(crate) fn parse(s: &'a str) -> Option<Self> {
        s.split('.')
            .all(|label| !label.is_empty() && label.bytes().all(label_byte))
            .then_some(Self(s))
    }
}

fn label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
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
}

#[test]
fn debug_omits_payloads() {
    for host in ["private.example", "192.0.2.34"] {
        let name = ReferenceName::parse(host).unwrap();
        assert!(!alloc::format!("{name:?} {name:#?}").contains(host));
    }
}
