//! Owned certificates and shared certificate helpers.

mod admission;
mod candidate;
mod frame;
mod inspection;
mod owned;
mod tbs;
mod to_sign;

use super::extension::{DeclaredRole, KeyUsage};
use alloc::vec::Vec;
use straumr_crypto::der::PemLabel;
use straumr_crypto::keys::AnyPublicKey;

pub(crate) use admission::AdmissionError;
pub use admission::CertificateRef;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use frame::STRICT_READS;
pub(crate) use frame::{CaConstraints, CertFields};
#[cfg(all(
    feature = "system-trust",
    any(windows, target_os = "macos", test, feature = "test-support")
))]
pub(crate) use tbs::Located;
pub(crate) use to_sign::{Issuance, SigningWindow, check_tbs_for_signing};
#[cfg(any(test, feature = "test-support"))]
pub(crate) use to_sign::{TbsInput, encode_tbs};

const PEM_LABEL: PemLabel = PemLabel::Certificate;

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
    inspection:
        std::sync::OnceLock<Result<alloc::boxed::Box<inspection::Inspection>, super::Error>>,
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
pub struct Certificate(alloc::sync::Arc<owned::Decoded>);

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
    /// What a certificate of this version says of its holder, with what its basicConstraints say
    /// if it has them.
    fn ca_status(self, stated: Option<DeclaredRole>) -> CaStatus {
        match (stated, self) {
            (Some(DeclaredRole::Ca { path_len }), _) => CaStatus::Ca { path_len },
            (Some(DeclaredRole::EndEntity), _) | (None, Self::V3) => CaStatus::EndEntity,
            (None, Self::V1 | Self::V2) => CaStatus::LegacyUnstated,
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

/// Whether a certificate for the key `certified` is one for `key`, by the rules of
/// [`Certificate::subject_public_key_matches`].
pub(crate) fn certifies(certified: &AnyPublicKey, key: &AnyPublicKey) -> bool {
    match (certified, key) {
        (AnyPublicKey::Rsa(a) | AnyPublicKey::RsaPss(a, _), AnyPublicKey::Rsa(b))
        | (AnyPublicKey::Rsa(a), AnyPublicKey::RsaPss(b, _)) => {
            a.to_pkcs1_der() == b.to_pkcs1_der()
        }
        // Two restrictions are compared as well, and so is everything else.
        (AnyPublicKey::RsaPss(..), AnyPublicKey::RsaPss(..))
        | (AnyPublicKey::Ecdsa(_) | AnyPublicKey::X25519(_) | AnyPublicKey::MlDsa(_), _)
        | (_, AnyPublicKey::Ecdsa(_) | AnyPublicKey::X25519(_) | AnyPublicKey::MlDsa(_)) => {
            certified.to_spki_der() == key.to_spki_der()
        }
    }
}

#[cfg(test)]
mod tests;
