//! Owned certificates and shared certificate helpers.

mod build;
mod parse;

use alloc::vec::Vec;

use super::extension::KeyUsage;

pub use build::PreparedCertificate;
#[cfg(test)]
pub(crate) use build::{build_tbs_raw, legacy_extensions};
pub use parse::SanIp;
pub(super) use parse::parse_dns_names;

/// Upper bound on the number of entries accepted in a certificate's
/// `extensions` field.
///
/// Duplicate-extension detection in [`Certificate::walk_extensions`] is a
/// linear scan over the OIDs seen so far, so one walk is quadratic in the
/// entry count - and every extension accessor (`key_usage`,
/// `ca_status`, `subject_alt_names`, ...) walks the field afresh, more
/// than a dozen times per certificate during path validation, for every
/// certificate in a peer-supplied chain, before anything about the chain is
/// trusted. A 128 KiB TLS `Certificate` message can carry a single cert with
/// ~10 000 minimal, distinct extensions, which would cost on the order of
/// 10^9 slice comparisons per handshake. Real certificates carry well under
/// twenty extensions (the CA/Browser Forum profile lists about a dozen), so
/// 64 leaves room for issuer-specific extensions. CSRs use the same
/// limit for the extensions they request. CRLs carry a smaller set.
pub(super) const MAX_CERT_EXTENSIONS: usize = super::limits::VERIFY_LIMITS.certificate_extensions;

/// A parsed/owned X.509 certificate, stored as its DER encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    der: Vec<u8>,
}

/// CA authorization declared by a certificate's basicConstraints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaStatus {
    /// A v3 certificate without CA authorization.
    EndEntity,
    /// An explicitly authorized CA, with an optional path length limit.
    Ca { path_len: Option<u32> },
    /// A v1 or v2 certificate, from before extensions were supported.
    LegacyUnstated,
}

#[derive(Clone, Copy)]
pub(crate) enum CaRole {
    Anchor,
    Intermediate,
    Leaf,
    OcspResponder,
}

impl CaStatus {
    pub(crate) fn permits(self, usage: KeyUsage, role: CaRole) -> bool {
        use super::KeyUsageBit::KeyCertSign;

        let declared_ca = matches!(self, Self::Ca { .. });
        match role {
            CaRole::Anchor | CaRole::Intermediate => {
                (declared_ca || matches!((self, role), (Self::LegacyUnstated, CaRole::Anchor)))
                    && usage.permits(KeyCertSign)
            }
            CaRole::Leaf => declared_ca || !usage.is_set(KeyCertSign),
            CaRole::OcspResponder => !declared_ca && !usage.is_set(KeyCertSign),
        }
    }
}

/// A configured anchor may terminate a path if it can issue certificates
/// or the path consists of the exact configured leaf certificate.
pub(crate) fn anchor_allows_path(issues: bool, exact_leaf: bool) -> bool {
    issues || exact_leaf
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

/// Parses an IPv4 dotted-quad string into 4 bytes. Returns `None` for
/// anything that is not exactly four canonical decimal labels in `0..=255`:
/// each label is 1-3 ASCII digits, with no sign and no leading zero (`"0"`
/// itself excepted).
///
/// The strictness is the point. `str::parse::<u32>` (used here before)
/// accepts `"+10"` and `"010"`, so `"010.0.0.1"` parsed as 10.0.0.1 - while
/// libc's `inet_aton` reads a leading-zero label as *octal* (`010` = 8) and
/// connects to 8.0.0.1. A reference identifier that means one address to
/// the resolver must not be matched against an iPAddress SAN as another.
/// Such ambiguous forms now parse as nothing, so they authenticate nothing:
/// they are not IP literals, and the dNSName matcher refuses IP-shaped
/// hosts.
pub(crate) fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut count = 0usize;
    for label in s.split('.') {
        if count >= 4 {
            return None;
        }
        let digits = label.as_bytes();
        if digits.is_empty()
            || digits.len() > 3
            || !digits.iter().all(u8::is_ascii_digit)
            || (digits.len() > 1 && digits[0] == b'0')
        {
            return None;
        }
        let n = digits
            .iter()
            .fold(0u32, |acc, d| acc * 10 + u32::from(d - b'0'));
        if n > 255 {
            return None;
        }
        out[count] = u8::try_from(n).ok()?;
        count += 1;
    }
    if count != 4 {
        return None;
    }
    Some(out)
}
