//! Reference identities shared by certificate issuance and TLS verification.
use crate::x509::cert::looks_like_ip_literal;
use alloc::string::String;
use core::net::IpAddr;

pub(crate) enum ReferenceName {
    Ip(IpAddr),
    Dns(String),
}

impl ReferenceName {
    pub(crate) fn parse(host: &str) -> Option<Self> {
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
        Some(Self::Dns(name.into()))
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
