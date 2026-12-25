//! Owned certificates and shared certificate helpers.

mod build;
mod parse;

use alloc::vec::Vec;

use super::extension::{ExtendedKeyUsage, KeyPurpose, KeyUsage};

pub use build::PreparedCertificate;
#[cfg(test)]
pub(crate) use build::{build_tbs_raw, legacy_extensions};
pub(super) use build::{check_extensions, names_from_strings};
pub use parse::SanIp;
pub(super) use parse::parse_general_names;
pub(crate) use parse::{
    CaConstraints, CertFields, ParsedCert, Policies, PolicyLimits, SubjectAltNames, dns_san_name,
};

/// Upper bound on the number of entries accepted in a certificate's
/// `extensions` field.
///
/// Duplicate-extension detection in [`Certificate::walk_extensions`] is a
/// linear scan over the OIDs seen so far, so one walk is quadratic in the
/// entry count. Checked decoding walks the extensions once. Even then,
/// a 128 KiB TLS `Certificate` message could carry one certificate with
/// ~10 000 minimal, distinct extensions, which would cost on the order of
/// 50 million slice comparisons per handshake. Real certificates carry well under
/// twenty extensions (the CA/Browser Forum profile lists about a dozen), so
/// 64 leaves room for issuer-specific extensions. CSRs use the same
/// limit for the extensions they request. CRLs carry a smaller set.
pub(super) const MAX_CERT_EXTENSIONS: usize = super::limits::VERIFY_LIMITS.certificate_extensions;

/// A parsed/owned X.509 certificate, stored as its DER encoding.
#[derive(Clone, PartialEq, Eq)]
pub struct Certificate {
    der: Vec<u8>,
}

impl core::fmt::Debug for Certificate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Certificate")
            .field("der_len", &self.der.len())
            .finish()
    }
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

/// The TLS authentication purpose applies to every issuer on the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChainPurpose {
    Server,
    Client,
}

impl ChainPurpose {
    pub(crate) fn required_eku(self) -> KeyPurpose {
        match self {
            Self::Server => KeyPurpose::SERVER_AUTH,
            Self::Client => KeyPurpose::CLIENT_AUTH,
        }
    }
}

/// The certificate's position determines critical extension processing,
/// issuing authority and permitted key usages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CaRole {
    Anchor,
    Intermediate,
    Leaf,
    OcspResponder,
}

impl CaRole {
    pub(crate) fn permits_eku(self, eku: &ExtendedKeyUsage, purpose: &KeyPurpose) -> bool {
        match self {
            Self::Anchor | Self::Intermediate => {
                matches!(eku, ExtendedKeyUsage::Absent)
                    || eku.contains(&KeyPurpose::ANY)
                    || eku.contains(purpose)
            }
            Self::Leaf => matches!(eku, ExtendedKeyUsage::Absent) || eku.contains(purpose),
            Self::OcspResponder => purpose == &KeyPurpose::OCSP_SIGNING && eku.contains(purpose),
        }
    }

    pub(crate) fn permits_usage(self, usage: KeyUsage) -> bool {
        use super::KeyUsageBit::*;
        match self {
            Self::Anchor | Self::Intermediate => usage.permits(KeyCertSign),
            Self::Leaf => usage.permits(DigitalSignature),
            Self::OcspResponder => usage.permits(DigitalSignature) || usage.permits(NonRepudiation),
        }
    }
}

impl CaStatus {
    pub(crate) fn permits(self, usage: KeyUsage, role: CaRole) -> bool {
        use super::KeyUsageBit::KeyCertSign;

        let declared_ca = matches!(self, Self::Ca { .. });
        match role {
            CaRole::Anchor | CaRole::Intermediate => {
                (declared_ca || matches!((self, role), (Self::LegacyUnstated, CaRole::Anchor)))
                    && role.permits_usage(usage)
            }
            CaRole::Leaf => declared_ca || !usage.is_set(KeyCertSign),
            CaRole::OcspResponder => !declared_ca && !usage.is_set(KeyCertSign),
        }
    }

    /// Whether the certificate is of somebody who signs certificates or CRLs.
    /// Those name their issuer, so its subject cannot be empty (RFC 5280
    /// §4.1.2.6), whatever else names it.
    pub(super) fn needs_subject(self, usage: KeyUsage) -> bool {
        use super::KeyUsageBit::{CrlSign, KeyCertSign};
        matches!(self, Self::Ca { .. }) || usage.is_set(KeyCertSign) || usage.is_set(CrlSign)
    }
}

/// A configured anchor may terminate a path if it can issue certificates
/// or the path consists of the exact configured leaf certificate.
pub(crate) fn anchor_allows_path(issues: bool, exact_leaf: bool) -> bool {
    issues || exact_leaf
}

/// Parses an IPv4 dotted-quad string into 4 bytes. Returns `None` for
/// anything that is not exactly four canonical decimal labels in `0..=255`:
/// each label is 1-3 ASCII digits, with no sign and no leading zero (`"0"`
/// itself excepted).
///
/// The strictness is the point. `str::parse::<u32>`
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
