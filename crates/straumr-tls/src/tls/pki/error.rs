//! Keep the reason for a refusal through branch selection and signature
//! memoization. Only the TLS boundary chooses a wire-facing error.
use crate::{tls::Error, x509::KeyUsageBit};
use straumr_diagnostics::{CertificateRejection, CrlRejection};

use crate::signature_registry::SignatureRefusal;

impl From<SignatureRefusal> for CrlRejection {
    fn from(reason: SignatureRefusal) -> Self {
        match reason {
            SignatureRefusal::UnsupportedAlgorithm => Self::UnsupportedAlgorithm,
            SignatureRefusal::DisallowedAlgorithm => Self::DisallowedAlgorithm,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NameForm {
    MissingHost,
    Unsupported,
    Dns,
    Ip,
    Email,
    Uri,
    Directory,
}

/// Exhaustion of verification-wide work stops *all* branches. A policy
/// tree hitting its own node cap, by contrast, only rules out that path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Limit {
    CertificateCount,
    CertificateBytes,
    ChainBytes,
    Expansions,
    Signatures,
    Closures,
    Comparisons,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PathError {
    Malformed,
    InvalidSerial,
    DisallowedKey,
    UnsupportedCritical(crate::x509::UnsupportedExtension),
    RejectedIssuer,
    NotCa,
    KeyUsage(KeyUsageBit),
    Purpose,
    CaExtensionOnLeaf,
    ExactAnchorRequired,
    PathLen,
    NameConstraint(NameForm),
    Policy,
    PolicyNodes,
    PathDepth,
    Distrusted,
    RevocationUndetermined,
    Signature(SignatureRefusal),
    InvalidSignature,
    Expired,
    /// A response stapled on a certificate of the path does not vouch for it.
    OcspResponse,
    Revoked,
    UnknownIssuer,
    SelfSigned,
    Limit(Limit),
}

impl PathError {
    /// Failed issuer matches are less informative than a verified self
    /// signature. Neither can displace an actual path constraint failure. A
    /// staple is judged last, on a path that is complete but for it, so it
    /// says more than what stopped the other paths, a revocation aside.
    fn severity(&self) -> u8 {
        match self {
            Self::UnknownIssuer => 0,
            Self::InvalidSignature | Self::ExactAnchorRequired | Self::RejectedIssuer => 1,
            Self::SelfSigned => 2,
            Self::Expired => 4,
            Self::OcspResponse => 5,
            Self::Revoked => 6,
            Self::Limit(_) => 7,
            _ => 3,
        }
    }

    pub(super) fn remember(&mut self, other: Self) {
        if other.severity() > self.severity() {
            *self = other;
        }
    }

    pub(super) fn diagnostic(&self) -> CertificateRejection {
        use CertificateRejection as Cause;
        match self {
            Self::Malformed => Cause::Malformed,
            Self::InvalidSerial => Cause::InvalidSerial,
            Self::DisallowedKey => Cause::DisallowedKey,
            Self::UnsupportedCritical(_) => Cause::UnsupportedCritical,
            Self::RejectedIssuer => Cause::RejectedIssuer,
            Self::NotCa => Cause::NotCa,
            Self::KeyUsage(bit) => Cause::KeyUsage(*bit as u8),
            Self::Purpose => Cause::Purpose,
            Self::CaExtensionOnLeaf => Cause::CaExtensionOnLeaf,
            Self::ExactAnchorRequired => Cause::ExactAnchorRequired,
            Self::PathLen => Cause::PathLen,
            Self::NameConstraint(form) => match form {
                NameForm::MissingHost => Cause::MissingHost,
                NameForm::Unsupported => Cause::UnsupportedNameForm,
                NameForm::Dns => Cause::DnsConstraint,
                NameForm::Ip => Cause::IpConstraint,
                NameForm::Email => Cause::EmailConstraint,
                NameForm::Uri => Cause::UriConstraint,
                NameForm::Directory => Cause::DirectoryConstraint,
            },
            Self::Policy => Cause::Policy,
            Self::PolicyNodes => Cause::PolicyNodeLimit,
            Self::PathDepth => Cause::PathDepthLimit,
            Self::Distrusted => Cause::Distrusted,
            Self::RevocationUndetermined => Cause::RevocationUndetermined,
            Self::Signature(SignatureRefusal::UnsupportedAlgorithm) => Cause::UnsupportedAlgorithm,
            Self::Signature(SignatureRefusal::DisallowedAlgorithm) => Cause::DisallowedAlgorithm,
            Self::InvalidSignature => Cause::InvalidSignature,
            Self::Expired => Cause::Expired,
            Self::OcspResponse => Cause::OcspResponse,
            Self::Revoked => Cause::Revoked,
            Self::UnknownIssuer => Cause::UnknownIssuer,
            Self::SelfSigned => Cause::SelfSigned,
            Self::Limit(limit) => match limit {
                Limit::CertificateCount => Cause::CertificateCountLimit,
                Limit::CertificateBytes => Cause::CertificateSizeLimit,
                Limit::ChainBytes => Cause::ChainSizeLimit,
                Limit::Expansions => Cause::ExpansionLimit,
                Limit::Signatures => Cause::SignatureLimit,
                Limit::Closures => Cause::ClosureLimit,
                Limit::Comparisons => Cause::ComparisonLimit,
            },
        }
    }
}

impl From<crate::x509::Error> for PathError {
    fn from(error: crate::x509::Error) -> Self {
        match error {
            crate::x509::Error::Rsa(
                crate::rsa::Error::ModulusBits { .. }
                | crate::rsa::Error::Exponent
                | crate::rsa::Error::EvenModulus,
            )
            | crate::x509::Error::Ec(crate::ec::Error::InvalidInput) => Self::DisallowedKey,
            crate::x509::Error::UnsupportedAlgorithm => {
                Self::Signature(SignatureRefusal::UnsupportedAlgorithm)
            }
            _ => Self::Malformed,
        }
    }
}

impl From<crate::x509::ocsp::OcspCheckError> for PathError {
    fn from(_: crate::x509::ocsp::OcspCheckError) -> Self {
        Self::OcspResponse
    }
}

impl From<PathError> for Error {
    fn from(error: PathError) -> Self {
        match error {
            PathError::UnknownIssuer => Self::UnknownIssuer,
            PathError::SelfSigned => Self::SelfSignedCertificate,
            PathError::Expired => Self::CertificateExpired,
            PathError::OcspResponse => Self::OcspResponseInvalid,
            PathError::Revoked => Self::CertificateRevoked,
            PathError::Limit(_) | PathError::PathDepth => Self::PathLimit,
            _ => Self::BadCertificate,
        }
    }
}

/// A refused trust anchor or CRL. The store is unchanged on failure.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreError {
    Certificate(crate::x509::Error),
    UnsupportedCritical(crate::x509::UnsupportedExtension),
    Crl(crate::x509::CrlError),
    CrlAlgorithm(crate::x509::Error),
    CrlIssuer(crate::x509::Error),
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Certificate(e) => write!(f, "invalid trust anchor ({e})"),
            Self::UnsupportedCritical(_) => {
                f.write_str("unsupported critical trust anchor extension")
            }
            Self::Crl(e) => write!(f, "invalid CRL ({e})"),
            Self::CrlAlgorithm(e) => write!(f, "invalid CRL signature algorithm ({e})"),
            Self::CrlIssuer(e) => write!(f, "invalid CRL issuer ({e})"),
        }
    }
}

impl core::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Certificate(e) | Self::CrlAlgorithm(e) | Self::CrlIssuer(e) => Some(e),
            Self::Crl(e) => Some(e),
            Self::UnsupportedCritical(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_priority_is_independent_of_branch_order() {
        use PathError::*;
        for pair in [
            UnknownIssuer,
            InvalidSignature,
            SelfSigned,
            Distrusted,
            Expired,
            OcspResponse,
            Revoked,
            Limit(super::Limit::Signatures),
        ]
        .windows(2)
        {
            let mut forward = pair[0].clone();
            forward.remember(pair[1].clone());
            let mut reverse = pair[1].clone();
            reverse.remember(pair[0].clone());
            assert_eq!(forward, pair[1]);
            assert_eq!(reverse, pair[1]);
        }
    }
}
