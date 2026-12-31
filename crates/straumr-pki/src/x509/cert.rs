//! Owned certificates and shared certificate helpers.

mod build;
mod parse;
#[cfg(all(
    feature = "system-trust",
    any(windows, target_os = "macos", test, feature = "test-support")
))]
pub(crate) use parse::Located;

use alloc::vec::Vec;

use super::extension::KeyUsage;

pub(super) use build::check_extensions;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use build::{build_tbs_raw, legacy_extensions};
pub use parse::CertificateRef;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use parse::STRICT_READS;
pub(super) use parse::parse_general_names;
pub(crate) use parse::{
    AdmissionError, CaConstraints, CertFields, Kind, PeerError, PeerRole, Policies, PolicyLimits,
    Processing, SubjectAltNames, ValidityCheck, certifies, dns_san_name,
};

/// A potentially malformed or unsigned document. Each field
/// can be inspected independently of unrelated faults.
#[derive(Clone)]
pub struct CertificateInspection {
    document: alloc::sync::Arc<Document>,
}

// Offsets and the immutable allocation they address share one lifetime,
// even when the first inspection takes place after a clone.
struct Document {
    der: alloc::sync::Arc<Vec<u8>>,
    inspection: std::sync::OnceLock<Result<alloc::boxed::Box<parse::Inspection>, super::Error>>,
    well_formed: std::sync::OnceLock<Result<(), super::Error>>,
}

impl CertificateInspection {
    fn owned(der: Vec<u8>) -> Self {
        Self {
            document: alloc::sync::Arc::new(Document {
                der: alloc::sync::Arc::new(der),
                inspection: Default::default(),
                well_formed: Default::default(),
            }),
        }
    }
}

impl PartialEq for CertificateInspection {
    fn eq(&self, other: &Self) -> bool {
        self.to_der() == other.to_der()
    }
}
impl Eq for CertificateInspection {}

impl core::fmt::Debug for CertificateInspection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CertificateInspection")
            .field("der_len", &self.to_der().len())
            .finish()
    }
}

/// A fully decoded certificate. Trust, key policy and signature verification are separate.
#[derive(Clone)]
pub struct Certificate(alloc::sync::Arc<parse::Decoded>);

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.to_der() == other.to_der()
    }
}
impl Eq for Certificate {}

impl core::fmt::Debug for Certificate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Certificate")
            .field("der_len", &self.to_der().len())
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Version {
    V1 = 0,
    V2 = 1,
    V3 = 2,
}

impl Version {
    fn unstated(self) -> CaStatus {
        match self {
            Self::V1 | Self::V2 => CaStatus::LegacyUnstated,
            Self::V3 => CaStatus::EndEntity,
        }
    }

    fn unique_ids(self) -> bool {
        matches!(self, Self::V2 | Self::V3)
    }

    fn extensions(self) -> bool {
        self == Self::V3
    }
}

impl CaStatus {
    /// Whether the certificate is of somebody who signs certificates or CRLs.
    /// Those name their issuer, so its subject cannot be empty (RFC 5280
    /// §4.1.2.6), whatever else names it.
    pub(super) fn needs_subject(self, usage: KeyUsage) -> bool {
        use super::KeyUsageBit::{CrlSign, KeyCertSign};
        matches!(self, Self::Ca { .. }) || usage.is_set(KeyCertSign) || usage.is_set(CrlSign)
    }
}

impl AsRef<[u8]> for Certificate {
    fn as_ref(&self) -> &[u8] {
        self.to_der()
    }
}
impl AsRef<[u8]> for CertificateInspection {
    fn as_ref(&self) -> &[u8] {
        self.to_der()
    }
}
