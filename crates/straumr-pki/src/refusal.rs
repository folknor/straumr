use crate::{CertificateReason, ChainIndex, OcspIndex, pki::Fault};
use alloc::sync::Arc;
/// What kind of refusal it is, for whoever has to answer the peer, as TLS does with an alert.
/// Windows and macOS tell more apart than the reason can say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Classification {
    /// No path leads to a root that is trusted.
    Untrusted,
    /// Out of date, or not valid yet.
    Validity,
    /// The issuer has revoked it.
    Revoked,
    /// What a stapled OCSP response says cannot be relied on.
    Status,
    /// The certificate, or the path, breaks a rule or the policy.
    Invalid,
    /// The certificate is of a kind that the verifier does not take.
    Unsupported,
    /// The verifier gave no reason that is known here.
    Unknown,
}
/// The peer's certificate was refused.
///
/// `Display` says why, and `source()` gives what is behind that reason, if
/// there is more to it.
///
/// Two are equal if they say the same, whichever [judgement](Self::judgement) they are from.
#[derive(Clone)]
pub struct CertificateError {
    detail: Arc<Detail>,
    judgement: Option<straumr_base::ids::JudgementId>,
}

impl PartialEq for CertificateError {
    fn eq(&self, other: &Self) -> bool {
        self.detail == other.detail
    }
}

impl Eq for CertificateError {}

#[derive(Clone, PartialEq, Eq)]
struct Detail {
    evidence: Evidence,
    classification: Classification,
}

#[derive(Clone, PartialEq, Eq)]
struct Evidence {
    platform: Option<crate::PlatformCode>,
    reason: CertificateReason,
    skips: Option<Arc<super::CrlSkips>>,
    position: Option<ChainIndex>,
    ocsp_position: Option<OcspIndex>,
}

impl CertificateError {
    /// Compare the reason, positions, platform code and CRL skips.
    /// Protocols that choose their own response compare that separately
    /// in place of the original classification.
    #[doc(hidden)]
    pub fn same_evidence(&self, other: &Self) -> bool {
        self.detail.evidence == other.detail.evidence
    }

    /// A refusal for this reason, of no certificate in particular.
    pub fn new(reason: CertificateReason) -> Self {
        Fault::from(reason).into()
    }

    /// Original platform code, also when a more specific reason is known.
    pub fn platform_code(&self) -> Option<crate::PlatformCode> {
        self.detail.evidence.platform
    }
    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    pub(crate) fn with_platform_code(mut self, code: crate::PlatformCode) -> Self {
        Arc::make_mut(&mut self.detail).evidence.platform = Some(code);
        self
    }

    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    pub(crate) fn with_classification(mut self, classification: Classification) -> Self {
        Arc::make_mut(&mut self.detail).classification = classification;
        self
    }

    /// The same refusal about the certificate at `position`.
    pub fn at(mut self, position: ChainIndex) -> Self {
        Arc::make_mut(&mut self.detail).evidence.position = Some(position);
        self
    }

    /// The same refusal, classification and evidence, for another reason.
    pub fn with_reason(mut self, reason: CertificateReason) -> Self {
        Arc::make_mut(&mut self.detail).evidence.reason = reason;
        self
    }

    /// The same refusal over the OCSP response that came with `entry` of the
    /// chain.
    pub fn with_ocsp_position(mut self, entry: OcspIndex) -> Self {
        Arc::make_mut(&mut self.detail).evidence.ocsp_position = Some(entry);
        self
    }

    /// Which lists failed to establish status, when a CRL check was
    /// requested and none vouched for this certificate.
    pub fn crl_skips(&self) -> Option<&super::CrlSkips> {
        self.detail.evidence.skips.as_deref()
    }

    /// Why.
    pub fn reason(&self) -> &CertificateReason {
        &self.detail.evidence.reason
    }

    /// Which certificate the failed check was about, counting from the leaf, 0,
    /// in the chain as the peer sent it. One that was sent twice counts where
    /// it came first.
    ///
    /// This is evidence from one attempted path, and does not say which
    /// certificate to replace. A signature or a constraint can fail because of
    /// the issuer that was tried, of another certificate above it, or of a local
    /// trust anchor, and other certificates may be at fault too. `None` if the
    /// failure cannot be laid to a single certificate that the peer sent.
    pub fn position(&self) -> Option<ChainIndex> {
        self.detail.evidence.position
    }

    /// The entry of the chain whose stapled OCSP response led to this, for
    /// [`CertChain::ocsp_response`](crate::CertChain::ocsp_response).
    /// It differs from [`position`](Self::position) if a certificate was sent
    /// twice and the response came with the second one.
    pub fn ocsp_position(&self) -> Option<OcspIndex> {
        self.detail.evidence.ocsp_position
    }

    /// What kind of refusal it is.
    pub fn classification(&self) -> Classification {
        self.detail.classification
    }
    /// Correlates the refusal with its search diagnostics.
    pub fn judgement(&self) -> Option<straumr_base::ids::JudgementId> {
        self.judgement
    }

    /// The same refusal, as the outcome of this judgement and of no other. A verifier can
    /// give the one that it had from an earlier connection.
    #[doc(hidden)]
    pub fn of_judgement(mut self, number: Option<straumr_base::ids::JudgementId>) -> Self {
        self.judgement = number;
        self
    }
}

impl From<CertificateReason> for CertificateError {
    fn from(reason: CertificateReason) -> Self {
        Self::new(reason)
    }
}

impl From<Fault> for CertificateError {
    fn from(fault: Fault) -> Self {
        use Classification as A;
        // Every certificate reason needs an explicit default classification. Verifiers
        // may override it independently of the evidence reported locally.
        let classification = match &fault.reason {
            CertificateReason::UnknownIssuer | CertificateReason::SelfSigned => A::Untrusted,
            CertificateReason::Expired
            | CertificateReason::NotYetValid
            | CertificateReason::OutsideValidity => A::Validity,
            CertificateReason::Revoked => A::Revoked,
            CertificateReason::OcspResponse(_) => A::Status,
            CertificateReason::Malformed(_)
            | CertificateReason::InvalidSerial
            | CertificateReason::DisallowedKey
            | CertificateReason::P256Issuer
            | CertificateReason::UnsupportedCritical(_)
            | CertificateReason::RejectedIssuerCandidate(_)
            | CertificateReason::NotCa
            | CertificateReason::MissingKeyUsage(_)
            | CertificateReason::ForbiddenKeyUsage(_)
            | CertificateReason::Purpose
            | CertificateReason::CaExtensionOnLeaf
            | CertificateReason::ExactAnchorRequired
            | CertificateReason::PathLen
            | CertificateReason::NameConstraint(_)
            | CertificateReason::Policy
            | CertificateReason::PathDepth
            | CertificateReason::Distrusted
            | CertificateReason::RevocationUndetermined
            | CertificateReason::UnsupportedAlgorithm
            | CertificateReason::DisallowedAlgorithm
            | CertificateReason::InvalidSignature(_)
            | CertificateReason::Limit(_)
            | CertificateReason::NameMismatch
            | CertificateReason::Missing
            | CertificateReason::StapledCrl(_)
            | CertificateReason::Verifier { .. } => A::Invalid,
        };
        Self {
            detail: Arc::new(Detail {
                evidence: Evidence {
                    platform: match fault.reason {
                        CertificateReason::Verifier { code } => code,
                        _ => None,
                    },
                    reason: fault.reason,
                    skips: fault.skips,
                    position: fault.position,
                    ocsp_position: fault.ocsp_position,
                },
                classification,
            }),
            judgement: None,
        }
    }
}

impl core::fmt::Debug for CertificateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut out = f.debug_struct("CertificateError");
        out.field("reason", &self.detail.evidence.reason)
            .field("position", &self.detail.evidence.position)
            .field("ocsp_position", &self.detail.evidence.ocsp_position)
            .field("classification", &self.detail.classification);
        if let Some(code) = self.platform_code() {
            out.field("platform", &code);
        }
        if let Some(number) = self.judgement {
            out.field("judgement", &number);
        }
        out.finish()
    }
}

impl core::fmt::Display for CertificateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the peer was not authenticated")?;
        if let Some(ChainIndex(index)) = self.position() {
            write!(f, " (attempted path, peer certificate index {index})")?;
        }
        if let Some(OcspIndex(index)) = self.ocsp_position() {
            write!(f, " (OCSP entry index {index})")?;
        }
        write!(f, ": {}", self.detail.evidence.reason)
    }
}

impl core::error::Error for CertificateError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        self.detail.evidence.reason.source()
    }
}
impl straumr_base::QuotesNobody for CertificateError {}
/// What tests compare refusals with.
#[cfg(feature = "test-support")]
#[doc(hidden)]
impl CertificateError {
    pub fn positioned(reason: CertificateReason, position: impl Into<Option<ChainIndex>>) -> Self {
        Fault::at(reason, position).into()
    }
    pub fn with_skips(
        self,
        items: impl IntoIterator<Item = (crate::model::PkiCrl, crate::model::CrlRejection)>,
    ) -> Self {
        Fault::at(self.reason().clone(), self.position())
            .with_skips(items)
            .into()
    }
}

#[cfg(test)]
pub(crate) mod expect {
    use super::CertificateError as Error;
    use super::*;
    pub(crate) use crate::pki::CertificateReason as Reason;
    pub(crate) use crate::pki::{Fault, PathLimit};

    /// The refusal of the peer's own certificate.
    pub(crate) fn refused(reason: CertificateReason) -> Error {
        Fault::at(reason, crate::ChainIndex(0)).into()
    }

    /// The refusal over the response that came with `entry`.
    pub(crate) fn stapled(
        reason: CertificateReason,
        position: ChainIndex,
        entry: OcspIndex,
    ) -> Error {
        Fault {
            ocsp_position: Some(entry),
            ..Fault::at(reason, position)
        }
        .into()
    }

    /// The reason and the evidence, without the classification.
    #[track_caller]
    pub(crate) fn why<T>(result: Result<T, impl Into<Error>>) -> Fault {
        why_err(result.err().expect("the certificate was accepted").into())
    }

    #[track_caller]
    pub(crate) fn why_err(error: impl core::borrow::Borrow<Error>) -> Fault {
        let refusal = error.borrow();
        Fault {
            reason: refusal.reason().clone(),
            skips: refusal.crl_skips().cloned().map(Into::into),
            position: refusal.position(),
            ocsp_position: refusal.ocsp_position(),
        }
    }
}
