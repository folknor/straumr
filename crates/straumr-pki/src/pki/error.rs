//! Why a certificate is refused, from the check that found it out to the
//! public error: through branch selection and signature memoization.
use crate::OcspCheckError;
use crate::model::{CrlRejection, StapleRejection};
use crate::signature_registry::SignatureRefusal;
use crate::x509::{KeyUsageBit, OcspError, UnsupportedExtension};
use alloc::boxed::Box;

impl From<SignatureRefusal> for CrlRejection {
    fn from(reason: SignatureRefusal) -> Self {
        match reason {
            SignatureRefusal::Mismatch => Self::InvalidSignature,
            SignatureRefusal::UnsupportedAlgorithm => Self::UnsupportedAlgorithm,
            SignatureRefusal::DisallowedAlgorithm => Self::DisallowedAlgorithm,
            SignatureRefusal::DisallowedKey => Self::DisallowedKey,
        }
    }
}

/// The kind of name that a name constraint refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameForm {
    /// No host name at all, below a CA that limits which there may be.
    MissingHost,
    /// A form that is constrained and that this crate cannot compare.
    Unsupported,
    /// A DNS name.
    Dns,
    /// An IP address.
    Ip,
    /// An email address.
    Email,
    /// A URI.
    Uri,
    /// A directory name, the subject included.
    Directory,
}

/// A bound on the work one verification may take. Reaching it ends the
/// verification, whatever paths are left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathLimit {
    /// The number of certificates sent.
    CertificateCount,
    /// The size of one certificate.
    CertificateBytes,
    /// The size of all certificates together.
    ChainBytes,
    /// Attempts to extend a path.
    Expansions,
    /// Signature checks, those of CRLs and OCSP responses included.
    Signatures,
    /// Complete paths tried.
    Closures,
    /// Name constraint comparisons.
    Comparisons,
}

// Most refusals are already safe to report whole. Declare those once. Only
// recursive causes and fields that can retain peer data need a separate view.
macro_rules! certificate_reasons {
    ($($(#[$doc:meta])* $name:ident $(($field:ident: $ty:ty))?,)*) => {
        /// Why the peer's certificate was refused.
        ///
        /// One verification can try several paths and find a fault in each. The reason
        /// is the gravest of them, not a complete list.
        #[derive(Clone, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum CertificateReason {
            /// The signature on it does not verify. Where this crate has checked it, that is with the
            /// key of the issuer that was tried, and the cause has what the verification
            /// found. Not every algorithm tells a malformed signature from one by another key or over
            /// other data. A system or another verifier may give no cause.
            InvalidSignature(Option<crate::x509::Error>),
            /// It is not a certificate this crate can read, or its public key is
            /// mathematically impossible. The cause is what was wrong with it, unless
            /// only the system knows. With
            /// [`ExtensionLimit`](crate::x509::Error::ExtensionLimit),
            /// [`LimitExceeded`](crate::x509::Error::LimitExceeded),
            /// [`DocumentLimit`](crate::x509::Error::DocumentLimit) or
            /// [`UnsupportedName`](crate::x509::Error::UnsupportedName) that is a limit of this
            /// crate and need not be a defect.
            Malformed(Option<crate::x509::Error>),
            $($(#[$doc])* $name $(($ty))?,)*
            /// It has a critical extension that this crate does not know or cannot process where the
            /// certificate stands, or one with something in it that it does not know, such as a
            /// policy qualifier or an `otherName`. The certificate need not have a defect.
            UnsupportedCritical(UnsupportedExtension),
            /// The peer sent a certificate with the name of the issuer looked for, and
            /// that one cannot be used, for the reason given. The position is its own.
            /// It has the right name and no more: it may not be the real issuer.
            RejectedIssuerCandidate(Box<CertificateReason>),
            /// An OCSP response stapled on it does not vouch for it.
            OcspResponse(OcspRefusal),
            /// The CRL the server stapled cannot be read: it is malformed, has more or
            /// another kind of name than this crate reads, or has an
            /// extension that this crate would have to act on and cannot. Any other
            /// fault is reported instead of this one.
            StapledCrl(crate::x509::CrlError),
            /// An external verifier refused it without a more specific reason.
            Verifier {
                /// The system's own code, as in its headers.
                code: Option<crate::PlatformCode>,
            },
        }

        /// As a derive has it, but for the reason within a reason: anybody can nest these as deep
        /// as they like.
        impl core::fmt::Debug for CertificateReason {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self {
                    $(Self::$name $(($field))? => {
                        f.debug_tuple(stringify!($name)) $(.field($field))? .finish()
                    })*
                    Self::Malformed(cause) => f.debug_tuple("Malformed").field(cause).finish(),
                    Self::InvalidSignature(cause) => f.debug_tuple("InvalidSignature").field(cause).finish(),
                    Self::UnsupportedCritical(extension) => {
                        f.debug_tuple("UnsupportedCritical").field(extension).finish()
                    }
                    Self::RejectedIssuerCandidate(reason) => f
                        .debug_tuple("RejectedIssuerCandidate")
                        .field(&straumr_base::Shown::new(&**reason))
                        .finish(),
                    Self::OcspResponse(why) => f.debug_tuple("OcspResponse").field(why).finish(),
                    Self::StapledCrl(why) => f.debug_tuple("StapledCrl").field(why).finish(),
                    Self::Verifier { code } => {
                        f.debug_struct("Verifier").field("code", code).finish()
                    }
                }
            }
        }

        /// A certificate refusal without peer-selected identifiers or recursive
        /// errors. A rejected issuer is reported by its own cause at its position.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum CertificateRejection {
            InvalidSignature(Option<crate::x509::ReportedError>),
            Malformed(Option<crate::x509::ReportedError>),
            $($name $(($ty))?,)*
            UnsupportedCritical,
            OcspResponse,
            OcspCheck(crate::model::StapleRejection),
            OcspResponder,
            OcspUnknown,
            OcspNoIssuer,
            StapledCrl,
            Verifier,
        }

        impl CertificateReason {
            /// The kind of reason, as the events have it.
            pub fn diagnostic(&self) -> CertificateRejection {
                use CertificateRejection as Cause;
                match self {
                    $(Self::$name $(($field))? => Cause::$name $((*$field))?,)*
                    Self::Malformed(cause) => Cause::Malformed(cause.as_ref().map(crate::x509::Error::reported)),
                    Self::InvalidSignature(cause) => Cause::InvalidSignature(cause.as_ref().map(crate::x509::Error::reported)),
                    Self::UnsupportedCritical(_) => Cause::UnsupportedCritical,
                    Self::RejectedIssuerCandidate(reason) => reason.diagnostic(),
                    Self::OcspResponse(why) => match why {
                        OcspRefusal::Response(_) => Cause::OcspResponse,
                        OcspRefusal::Check(error) => match crate::model::StapleRejection::of_check(error) {
                            Ok(reason) => Cause::OcspCheck(reason),
                            Err(_) => Cause::Limit(PathLimit::Signatures),
                        },
                        OcspRefusal::Responder(_) => Cause::OcspResponder,
                        OcspRefusal::StatusUnknown => Cause::OcspUnknown,
                        OcspRefusal::NoIssuer => Cause::OcspNoIssuer,
                    },
                    Self::StapledCrl(_) => Cause::StapledCrl,
                    Self::Verifier { .. } => Cause::Verifier,
                }
            }
        }
    };
}
certificate_reasons! {
    /// Its serial number is zero. With a negative one it is
    /// [`Malformed`](Self::Malformed).
    InvalidSerial,
    /// Its public key is of a kind or a size that the signature policy does
    /// not allow, or one that cannot sign at all. From the built-in
    /// verification it is the key of a local trust anchor if it has no position.
    /// Where Windows or macOS decides it can be an issuer's key that cannot be
    /// told from a P-256 key, which the
    /// [issuer policy](crate::IssuerPolicy) does not accept.
    DisallowedKey,
    /// It issued a certificate of the path and has a P-256 key, which the
    /// [issuer policy](crate::IssuerPolicy) does not accept. Nothing else is
    /// wrong with the path. The name of the peer has not been looked at then, nor
    /// whether a stapled CRL can be read. If several issuers have such a key, this
    /// is the one nearest to the peer's own certificate. Without a position it is
    /// a local trust anchor, even if the peer sent that too, or an issuer that
    /// Windows or macOS had from elsewhere.
    P256Issuer,
    /// It is used as an issuer and is not a CA.
    NotCa,
    /// Its key usage lacks this bit, which its place in the path needs.
    MissingKeyUsage(value: KeyUsageBit),
    /// Its key usage has this bit, which its key or place in the path rules out.
    ForbiddenKeyUsage(value: KeyUsageBit),
    /// It is not meant for what it is used for. The built-in verification goes by
    /// the extended key usage, and a system need not say what it went by.
    Purpose,
    /// It is the peer's own certificate and has an extension for CAs only.
    CaExtensionOnLeaf,
    /// It leads to a trust anchor that only vouches for itself, or it is the peer's own
    /// certificate, a CA, and not trusted as itself. A CA is trusted as itself if exactly that
    /// certificate is a trust anchor and either it is self-issued or its key usage lacks
    /// `keyCertSign`. Any other CA in a store is there as an issuer only, so adding the
    /// certificate does not help then (see
    /// [`RootCertStore::add_der`](crate::RootCertStore::add_der)).
    ExactAnchorRequired,
    /// The path is longer than an issuer in it allows. The position is that
    /// of the certificate that was one too many.
    PathLen,
    /// It has a name that an issuer above it may not certify.
    NameConstraint(value: NameForm),
    /// The path is not valid for any certificate policy, and must be.
    Policy,
    /// The path is longer than this crate follows.
    PathDepth,
    /// Its key or the certificate itself is on the distrust list.
    /// From the built-in verification that is a local trust anchor if it has no
    /// position.
    Distrusted,
    /// CRLs name its issuer, and none of them can be used.
    RevocationUndetermined,
    /// The verifier does not support the signature algorithm. In built-in
    /// path search a known algorithm with an incompatible issuer key gives
    /// [`InvalidSignature`](Self::InvalidSignature).
    UnsupportedAlgorithm,
    /// Its signature algorithm is not one the signature policy allows.
    DisallowedAlgorithm,
    /// The verifier did not specify which end of validity was exceeded.
    OutsideValidity,
    /// The evaluation time precedes the validity period.
    NotYetValid,
    /// The evaluation time follows the validity period.
    Expired,
    /// It is revoked, says a CRL or a stapled OCSP response.
    Revoked,
    /// The path leads to no trust anchor.
    UnknownIssuer,
    /// It is signed with its own key and is no trust anchor. The built-in
    /// verification has not looked at its name then.
    SelfSigned,
    /// The verification took more work than it may.
    Limit(value: PathLimit),
    /// It is issued for another name than the one asked for. The built-in
    /// verification says so only of a certificate it trusts. With a platform
    /// verifier the name comes first, and nothing is said about trust.
    NameMismatch,
    /// The peer sent no certificate where it has to have one.
    Missing,
}

/// Why a stapled OCSP response does not vouch for its certificate.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OcspRefusal {
    /// It is none that says anything: it cannot be read, or the responder gave an error in
    /// place of a status.
    Response(OcspError),
    /// It is not authentic, out of date or about something else.
    Check(OcspCheckError),
    /// The certificate of the responder that signed it is itself refused.
    Responder(Box<CertificateReason>),
    /// It is authentic, and the responder does not know the certificate.
    StatusUnknown,
    /// Nobody is there to judge it by: this path trusts the certificate as
    /// itself and has no issuer above it. Another path may have had one.
    NoIssuer,
}

impl core::fmt::Debug for OcspRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Response(cause) => f.debug_tuple("Response").field(cause).finish(),
            Self::Check(cause) => f.debug_tuple("Check").field(cause).finish(),
            // It can hold another one of these.
            Self::Responder(reason) => f
                .debug_tuple("Responder")
                .field(&straumr_base::Shown::new(&**reason))
                .finish(),
            Self::StatusUnknown => f.write_str("StatusUnknown"),
            Self::NoIssuer => f.write_str("NoIssuer"),
        }
    }
}

impl core::fmt::Display for OcspRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Response(_) => "the stapled OCSP response cannot be used",
            Self::Check(_) => "the stapled OCSP response cannot be relied on",
            Self::Responder(_) => "the certificate of the OCSP responder is refused",
            Self::StatusUnknown => "the OCSP responder does not know the certificate",
            Self::NoIssuer => "the certificate is trusted as itself, without an issuer to judge the OCSP response by",
        })
    }
}

impl core::error::Error for OcspRefusal
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Response(cause) => Some(cause),
            Self::Check(cause) => Some(cause),
            Self::Responder(reason) => Some(&**reason),
            Self::StatusUnknown | Self::NoIssuer => None,
        }
    }
}
impl straumr_base::QuotesNobody for OcspRefusal {}

impl core::fmt::Display for CertificateReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Malformed(_) => "the certificate cannot be read",
            Self::InvalidSerial => "the serial number is not positive",
            Self::DisallowedKey => "the public key is of a kind or size that is not allowed",
            Self::P256Issuer => {
                "an issuer has a P-256 key, which the issuer policy does not accept"
            }
            Self::UnsupportedCritical(_) => "a critical extension is not supported",
            Self::RejectedIssuerCandidate(_) => "an issuer certificate the peer sent is unusable",
            Self::NotCa => "the issuer is not a CA",
            Self::MissingKeyUsage(rule) => return write!(f, "missing key usage ({rule:?})"),
            Self::ForbiddenKeyUsage(rule) => return write!(f, "forbidden key usage ({rule:?})"),
            Self::Purpose => "the certificate is not meant for this use",
            Self::CaExtensionOnLeaf => "the peer's own certificate has an extension for CAs",
            Self::ExactAnchorRequired => "the certificate is not trusted as itself",
            Self::PathLen => "the path is longer than an issuer allows",
            Self::NameConstraint(rule) => {
                return write!(
                    f,
                    "a name is outside what the issuer may certify ({rule:?})"
                );
            }
            Self::Policy => "the path is valid for no certificate policy",
            Self::PathDepth => "the path has too many certificates",
            Self::Distrusted => "the certificate or its key is distrusted",
            Self::RevocationUndetermined => "no CRL of the issuer can be used",
            Self::UnsupportedAlgorithm => "the signature algorithm is not supported",
            Self::DisallowedAlgorithm => {
                "the signature algorithm is not allowed by the signature policy"
            }
            Self::InvalidSignature(_) => "the signature on the certificate does not verify",
            Self::Expired => "the certificate has expired",
            Self::NotYetValid => "the certificate is not yet valid",
            Self::OutsideValidity => "the certificate is outside its validity period",
            Self::OcspResponse(_) => "a stapled OCSP response does not vouch for the certificate",
            Self::Revoked => "the certificate is revoked",
            Self::UnknownIssuer => "the issuer is unknown",
            Self::SelfSigned => "the certificate is self-signed and not trusted",
            Self::Limit(rule) => return write!(f, "verification work limit reached ({rule:?})"),
            Self::NameMismatch => "the certificate is not valid for the requested name",
            Self::Missing => "the peer sent no certificate",
            Self::StapledCrl(_) => "the stapled CRL cannot be read",
            Self::Verifier { code: None } => "the certificate verifier refused it",
            Self::Verifier { code: Some(code) } => {
                return write!(f, "the certificate verifier refused it (code {code:?})");
            }
        })
    }
}

impl core::error::Error for CertificateReason
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Malformed(Some(cause)) | Self::InvalidSignature(Some(cause)) => Some(cause),
            Self::RejectedIssuerCandidate(reason) => Some(&**reason),
            Self::OcspResponse(refusal) => Some(refusal),
            Self::StapledCrl(refusal) => Some(refusal),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for CertificateReason {}

impl From<crate::x509::ValidityError> for CertificateReason {
    fn from(error: crate::x509::ValidityError) -> Self {
        match error {
            crate::x509::ValidityError::Expired => Self::Expired,
            crate::x509::ValidityError::NotYetValid => Self::NotYetValid,
        }
    }
}

/// Priority among alternative paths. Position, alert classification and
/// whether a particular conformance case got an answer are independent
/// questions. For example a byte limit may concern one certificate.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Priority {
    UnknownIssuer,
    Candidate,
    SelfSigned,
    Path,
    Validity,
    Completed,
    Limit,
    Revoked,
}

impl CertificateReason {
    /// Failed issuer matches are less informative than a verified self
    /// signature. Neither can displace an actual path constraint failure. A
    /// staple and the keys of the issuers are judged last, on a path that is
    /// complete but for them, so they say more than what stopped the other
    /// paths, a revocation aside. What is nested in a reason never counts.
    fn priority(&self) -> Priority {
        match self {
            Self::UnknownIssuer => Priority::UnknownIssuer,
            Self::InvalidSignature(_)
            | Self::ExactAnchorRequired
            | Self::RejectedIssuerCandidate(_) => Priority::Candidate,
            Self::SelfSigned => Priority::SelfSigned,
            Self::Expired | Self::NotYetValid | Self::OutsideValidity => Priority::Validity,
            Self::OcspResponse(_) | Self::P256Issuer => Priority::Completed,
            // A limit stops the search even when a verified revocation
            // already tells us more about the refusal.
            Self::Limit(_) => Priority::Limit,
            Self::Revoked => Priority::Revoked,
            Self::Malformed(_)
            | Self::InvalidSerial
            | Self::DisallowedKey
            | Self::UnsupportedCritical(_)
            | Self::NotCa
            | Self::MissingKeyUsage(_)
            | Self::ForbiddenKeyUsage(_)
            | Self::Purpose
            | Self::CaExtensionOnLeaf
            | Self::PathLen
            | Self::NameConstraint(_)
            | Self::Policy
            | Self::PathDepth
            | Self::Distrusted
            | Self::RevocationUndetermined
            | Self::UnsupportedAlgorithm
            | Self::DisallowedAlgorithm
            | Self::NameMismatch
            | Self::Missing
            | Self::StapledCrl(_)
            | Self::Verifier { .. } => Priority::Path,
        }
    }

    pub(super) fn can_explain_as_self_signed(&self) -> bool {
        self.priority() < Priority::SelfSigned
    }

    /// Whether a certificate or a constraint of a path was at fault, as opposed to
    /// an issuer that is missing or did not fit.
    pub(super) fn is_path_fault(&self) -> bool {
        self.priority() > Priority::SelfSigned
    }

    /// Whether it can be laid to the certificate at which it came up. A bound
    /// on the work is about the whole search, but for the size of a single
    /// certificate. No policy may be left long before the
    /// certificate that needed a policy.
    fn concerns_one_certificate(&self) -> bool {
        match self {
            Self::Limit(limit) => *limit == PathLimit::CertificateBytes,
            Self::PathDepth | Self::Policy => false,
            Self::Malformed(_)
            | Self::InvalidSerial
            | Self::DisallowedKey
            | Self::P256Issuer
            | Self::UnsupportedCritical(_)
            | Self::RejectedIssuerCandidate(_)
            | Self::NotCa
            | Self::MissingKeyUsage(_)
            | Self::ForbiddenKeyUsage(_)
            | Self::Purpose
            | Self::CaExtensionOnLeaf
            | Self::ExactAnchorRequired
            | Self::PathLen
            | Self::NameConstraint(_)
            | Self::Distrusted
            | Self::RevocationUndetermined
            | Self::UnsupportedAlgorithm
            | Self::DisallowedAlgorithm
            | Self::InvalidSignature(_)
            | Self::Expired
            | Self::NotYetValid
            | Self::OutsideValidity
            | Self::OcspResponse(_)
            | Self::Revoked
            | Self::UnknownIssuer
            | Self::SelfSigned
            | Self::NameMismatch
            | Self::Missing
            | Self::StapledCrl(_)
            | Self::Verifier { .. } => true,
        }
    }

    /// For a subject key that could not be read or is not admitted. The
    /// signature algorithm of the certificate has nothing to do with it. A key
    /// of a kind or a size that is refused is one thing, and a key that no policy
    /// could make work another, such as a point that is not on its curve.
    pub(crate) fn of_key(error: crate::x509::Error) -> Self {
        use crate::x509::Error;
        use straumr_crypto::rsa;
        match error {
            Error::RsaKey(rsa::Error::ModulusBits { .. })
            | Error::UnknownKeyAlgorithm(_)
            | Error::UnknownKeyCurve(_)
            | Error::UnsupportedAlgorithm
            | Error::UnsupportedPssParameters
            | Error::DisallowedKey => Self::DisallowedKey,
            error => Self::Malformed(Some(error)),
        }
    }

    /// For an error in decoding the certificate's fields. Not a `From`: an
    /// `x509::Error` from elsewhere can be about anything, and no fault of the
    /// certificate.
    pub(crate) fn of_fields(error: crate::x509::Error) -> Self {
        match error {
            crate::x509::Error::UnsupportedAlgorithm
            | crate::x509::Error::UnsupportedPssParameters => Self::UnsupportedAlgorithm,
            error => Self::Malformed(Some(error)),
        }
    }
}

impl From<OcspCheckError> for CertificateReason {
    fn from(cause: OcspCheckError) -> Self {
        Self::OcspResponse(match cause {
            // Of the response itself, like any other part of it that cannot be read.
            OcspCheckError::Extension(cause) => OcspRefusal::Response(cause),
            cause => OcspRefusal::Check(cause),
        })
    }
}

/// What a check of one certificate's signature under one key found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum SignatureFault {
    /// Nothing was checked.
    Refused(SignatureRefusal),
    Invalid(crate::x509::Error),
}

/// Why the attempted path could not establish revocation status.
/// A policy rejection includes refusals of the signing key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrlSkips {
    details: alloc::vec::Vec<(crate::model::PkiCrl, CrlRejection)>,
    omitted: usize,
}

impl CrlSkips {
    /// The first skipped lists and their reasons in evaluation order.
    pub fn details(&self) -> &[(crate::model::PkiCrl, CrlRejection)] {
        &self.details
    }

    /// How many further skips exceeded the diagnostic bound.
    pub fn omitted(&self) -> usize {
        self.omitted
    }

    pub(super) fn record(&mut self, id: crate::model::PkiCrl, reason: CrlRejection) {
        if self.details.len() < super::limits::DETAILS {
            self.details.push((id, reason));
        } else {
            self.omitted += 1;
        }
    }
}

/// A reason with the evidence for it. Whatever check finds the fault says which
/// certificate it is about: that need not be the one the search is at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Fault {
    pub(crate) reason: CertificateReason,
    pub(crate) skips: Option<alloc::sync::Arc<CrlSkips>>,
    /// In the chain as the peer sent it, where a certificate sent twice counts
    /// where it came first.
    pub(crate) position: Option<crate::ChainIndex>,
    /// The entry of that chain whose OCSP response it is.
    pub(crate) ocsp_position: Option<crate::OcspIndex>,
}

/// A fault that is laid to no certificate the peer sent.
impl From<CertificateReason> for Fault {
    fn from(reason: CertificateReason) -> Self {
        Self {
            reason,
            position: None,
            skips: None,
            ocsp_position: None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Fault {
    pub(crate) fn with_skips(
        mut self,
        items: impl IntoIterator<Item = (crate::model::PkiCrl, CrlRejection)>,
    ) -> Self {
        let mut skips = CrlSkips::default();
        for (id, reason) in items {
            skips.record(id, reason);
        }
        self.skips = Some(skips.into());
        self
    }
}

impl Fault {
    /// A fault of the certificate at `position`, `None` for a local anchor.
    pub(crate) fn at(
        reason: CertificateReason,
        position: impl Into<Option<crate::ChainIndex>>,
    ) -> Self {
        let position = position
            .into()
            .filter(|_| reason.concerns_one_certificate());
        Self {
            position,
            ..Self::from(reason)
        }
    }

    /// The fault that the response sent with `entry` shows in the certificate
    /// at `position`.
    pub(super) fn stapled(
        reason: CertificateReason,
        position: crate::ChainIndex,
        entry: crate::OcspIndex,
    ) -> Self {
        Self {
            ocsp_position: Some(entry),
            ..Self::at(reason, position)
        }
    }

    /// A key refusal belongs to the issuer. The algorithm and signature are the child's.
    pub(crate) fn signature(
        why: SignatureRefusal,
        child: Option<crate::ChainIndex>,
        issuer: Option<crate::ChainIndex>,
    ) -> Self {
        use CertificateReason as Reason;
        let reason = match why {
            SignatureRefusal::Mismatch => {
                Reason::InvalidSignature(Some(crate::x509::Error::KeyMismatch))
            }
            SignatureRefusal::DisallowedKey => return Self::at(Reason::DisallowedKey, issuer),
            SignatureRefusal::UnsupportedAlgorithm => Reason::UnsupportedAlgorithm,
            SignatureRefusal::DisallowedAlgorithm => Reason::DisallowedAlgorithm,
        };
        Self::at(reason, child)
    }

    /// Reason and evidence move together, and the first of two equally grave
    /// faults stays.
    pub(super) fn remember(&mut self, other: Self) {
        if other.reason.priority() > self.reason.priority() {
            *self = other;
        }
    }
}

/// A refused trust anchor. The store is unchanged on failure.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreError {
    /// The trust anchor is no certificate this crate can read.
    Certificate(crate::x509::Error),
    /// The trust anchor has a critical extension that this crate does not know or does not
    /// process on a trust anchor, or one with something in it that it does not know.
    UnsupportedCritical(UnsupportedExtension),
    /// The trust anchor asserts a key usage that its kind of key cannot have.
    ForbiddenKeyUsage(KeyUsageBit),
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Certificate(_) => "the trust anchor is not a usable certificate",
            Self::UnsupportedCritical(_) => {
                "the trust anchor has an unsupported critical extension"
            }
            Self::ForbiddenKeyUsage(rule) => return write!(f, "forbidden key usage ({rule:?})"),
        })
    }
}

impl core::error::Error for StoreError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Certificate(e) => Some(e),

            Self::UnsupportedCritical(_) | Self::ForbiddenKeyUsage(_) => None,
        }
    }
}
impl straumr_base::QuotesNobody for StoreError {}

impl StapleRejection {
    pub(super) fn of_check(
        error: &OcspCheckError,
    ) -> Result<StapleRejection, super::limits::Exhausted> {
        use crate::x509::Error;
        Ok(match error {
            OcspCheckError::SignatureLimit => {
                return Err(super::limits::Exhausted);
            }
            OcspCheckError::KeyPolicy
            | OcspCheckError::SignaturePolicy
            | OcspCheckError::X509(Error::UnsupportedAlgorithm | Error::UnknownKeyAlgorithm(_) | Error::UnknownKeyCurve(_) | Error::UnsupportedPssParameters) => {
                StapleRejection::Algorithm
            }
            OcspCheckError::InvalidSignature(_) => StapleRejection::Signature,
            // What is left to read once there is a pair are the certificates in the response.
            OcspCheckError::Embedded(..)
            | OcspCheckError::X509(_)
            | OcspCheckError::ResponderId
            | OcspCheckError::ResponderIssuer
            | OcspCheckError::ResponderKeyUsage
            | OcspCheckError::ResponderCa
            | OcspCheckError::ResponderSignature(_)
            | OcspCheckError::ResponderPurpose
            | OcspCheckError::ResponderCriticalExtension(_)
            | OcspCheckError::ResponderValidity => StapleRejection::Signer,
            OcspCheckError::NoMatchingResponse => StapleRejection::NoMatchingEntry,
            OcspCheckError::InvalidTime
            | OcspCheckError::FutureThisUpdate
            | OcspCheckError::Stale
            | OcspCheckError::MaxAgeExceeded => StapleRejection::NotCurrent,
            OcspCheckError::Extension(_)
            // No nonce is asked for.
            | OcspCheckError::NonceMissing
            | OcspCheckError::InvalidNonce(_)
            | OcspCheckError::NonceMismatch => StapleRejection::Unreadable,
        })
    }
}

#[cfg(test)]
mod preservation_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staple_diagnostics_preserve_freshness_and_exhaustion() {
        let event = |error| CertificateReason::from(error).diagnostic();
        let oid = straumr_crypto::oid!(1, 2, 3, 4);
        for error in [
            crate::x509::Error::UnknownKeyAlgorithm(oid.into()),
            crate::x509::Error::UnknownKeyCurve(oid.into()),
        ] {
            assert_eq!(
                event(OcspCheckError::X509(error)),
                CertificateRejection::OcspCheck(StapleRejection::Algorithm)
            );
        }
        assert_eq!(
            event(OcspCheckError::Stale),
            CertificateRejection::OcspCheck(StapleRejection::NotCurrent)
        );
        assert_eq!(
            event(OcspCheckError::SignatureLimit),
            CertificateRejection::Limit(PathLimit::Signatures)
        );
    }

    #[test]
    fn signature_refusals_belong_to_the_responsible_certificate() {
        use SignatureRefusal::*;
        let child = Some(crate::ChainIndex(0));
        let issuer = Some(crate::ChainIndex(1));
        for reason in [
            Mismatch,
            UnsupportedAlgorithm,
            DisallowedAlgorithm,
            DisallowedKey,
        ] {
            let fault = Fault::signature(reason, child, issuer);
            assert_eq!(
                fault.position,
                if reason == DisallowedKey {
                    issuer
                } else {
                    child
                }
            );
        }
    }

    #[test]
    fn validity_diagnostics_distinguish_direction_even_for_candidates() {
        for (reason, cause) in [
            (CertificateReason::Expired, CertificateRejection::Expired),
            (
                CertificateReason::NotYetValid,
                CertificateRejection::NotYetValid,
            ),
            (
                CertificateReason::OutsideValidity,
                CertificateRejection::OutsideValidity,
            ),
        ] {
            assert_eq!(reason.diagnostic(), cause);
            let candidate = CertificateReason::RejectedIssuerCandidate(reason.into());
            assert_eq!(candidate.diagnostic(), cause);
        }
    }

    #[test]
    fn failure_priority_is_independent_of_branch_order() {
        use CertificateReason::*;
        for pair in [
            UnknownIssuer,
            InvalidSignature(None),
            SelfSigned,
            Distrusted,
            Expired,
            OcspResponse(OcspRefusal::StatusUnknown),
            Limit(PathLimit::Signatures),
            Revoked,
        ]
        .windows(2)
        {
            let [low, high] = [0, 1].map(|i| Fault::at(pair[i].clone(), crate::ChainIndex(i)));
            let mut forward = low.clone();
            forward.remember(high.clone());
            let mut reverse = high.clone();
            reverse.remember(low);
            assert_eq!(forward, high);
            assert_eq!(reverse, high);
        }
    }

    /// Of two faults of one rank the first stays, with its own evidence. What
    /// is nested in a reason gives it no other rank.
    #[test]
    fn a_tie_keeps_the_first_fault_and_its_evidence() {
        use CertificateReason::*;
        let first = Fault::stapled(Revoked, crate::ChainIndex(1), crate::OcspIndex(2));
        let mut kept = first.clone();
        kept.remember(Fault::at(Revoked, crate::ChainIndex(0)));
        assert_eq!(kept, first);

        let expired = || Box::new(Expired);
        let candidate = Fault::at(RejectedIssuerCandidate(expired()), crate::ChainIndex(1));
        let mut kept = candidate.clone();
        kept.remember(Fault::at(InvalidSignature(None), crate::ChainIndex(0)));
        assert_eq!(kept, candidate);
        kept.remember(Fault::at(Purpose, crate::ChainIndex(0)));
        assert_eq!(kept.reason, Purpose);
    }

    #[test]
    fn what_no_certificate_explains_has_no_position() {
        use CertificateReason::*;
        for reason in [Limit(PathLimit::Signatures), PathDepth, Policy] {
            assert_eq!(
                Fault::at(reason.clone(), crate::ChainIndex(1)),
                Fault::from(reason)
            );
        }
        for reason in [Expired, Limit(PathLimit::CertificateBytes)] {
            assert_eq!(
                Fault::at(reason, crate::ChainIndex(1)).position,
                Some(crate::ChainIndex(1))
            );
        }
    }

    #[test]
    fn crl_key_policy_has_its_own_cause() {
        assert_eq!(
            CrlRejection::from(SignatureRefusal::DisallowedKey),
            CrlRejection::DisallowedKey
        );
    }
}
