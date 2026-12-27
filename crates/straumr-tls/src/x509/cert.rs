//! Owned certificates and shared certificate helpers.

mod build;
mod parse;

use alloc::vec::Vec;

use super::extension::{ExtendedKeyUsage, KeyPurpose, KeyUsage};

pub use build::PreparedCertificate;
#[cfg(test)]
pub(crate) use build::{build_tbs_raw, legacy_extensions};
pub(super) use build::{check_extensions, names_from_strings};
#[cfg(test)]
pub(crate) use parse::STRICT_READS;
pub(super) use parse::parse_general_names;
#[cfg(feature = "system-trust")]
pub(crate) use parse::parse_key_usage;
pub(crate) use parse::{
    CaConstraints, CertFields, ParsedCert, Policies, PolicyLimits, Processing, SubjectAltNames,
    certifies, dns_san_name,
};

/// Owned certificate DER. Inspection is lazy so even an unsigned certificate
/// can be inspected as far as its fields are readable.
#[derive(Clone)]
pub struct Certificate {
    der: Vec<u8>,
    inspection: std::sync::OnceLock<Result<alloc::sync::Arc<parse::Inspection>, super::Error>>,
    well_formed: std::sync::OnceLock<Result<(), super::Error>>,
}

impl Certificate {
    fn owned(der: Vec<u8>) -> Self {
        Self {
            der,
            inspection: Default::default(),
            well_formed: Default::default(),
        }
    }
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.der == other.der
    }
}
impl Eq for Certificate {}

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
    /// What a certificate of this version says by having no basicConstraints.
    fn unstated(version: u8) -> Self {
        if version < 3 {
            Self::LegacyUnstated
        } else {
            Self::EndEntity
        }
    }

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
