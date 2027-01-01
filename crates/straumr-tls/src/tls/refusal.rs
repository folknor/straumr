//! A refused certificate, and what a verifier can answer besides accepting.
use super::error::{AlertDescription, Error};
use super::{ChainIndex, OcspIndex};
use alloc::{boxed::Box, sync::Arc};
use straumr_base::Shown;
use straumr_pki::CertificateReason;

/// The peer's certificate was refused.
///
/// `Display` says why, and `source()` gives what is behind that reason, if
/// there is more to it.
///
/// Two are equal if they say the same, whichever [judgement](Self::judgement) they are from.
#[derive(Clone)]
pub struct CertificateError {
    detail: straumr_pki::CertificateError,
    alert: AlertDescription,
}

impl PartialEq for CertificateError {
    fn eq(&self, other: &Self) -> bool {
        self.alert == other.alert && self.detail.same_evidence(&other.detail)
    }
}

impl Eq for CertificateError {}

impl From<straumr_pki::CertificateError> for CertificateError {
    fn from(detail: straumr_pki::CertificateError) -> Self {
        use AlertDescription as A;
        use straumr_pki::Classification as C;
        let alert = match detail.classification() {
            C::Untrusted => A::UnknownCa,
            C::Validity => A::CertificateExpired,
            C::Revoked => A::CertificateRevoked,
            C::Status => A::BadCertificateStatusResponse,
            C::Invalid => A::BadCertificate,
            C::Unsupported => A::UnsupportedCertificate,
            C::Unknown => A::CertificateUnknown,
        };
        Self { detail, alert }
    }
}
impl CertificateError {
    pub(super) fn detail(&self) -> &straumr_pki::CertificateError {
        &self.detail
    }
    /// A refusal for `reason`, with the alert the built-in verification sends
    /// for it and without a position.
    pub fn new(reason: CertificateReason) -> Self {
        straumr_pki::CertificateError::new(reason).into()
    }

    /// Original platform code, also when a more specific reason is known.
    pub fn platform_code(&self) -> Option<crate::PlatformCode> {
        self.detail.platform_code()
    }
    /// The same refusal with another alert. The closure codes 0 and 90 cannot
    /// signal a failure, and `internal_error` is sent in their place. A verifier
    /// that chooses `internal_error` itself says that it could not check, see
    /// [`VerifierError`].
    pub fn with_alert(mut self, alert: AlertDescription) -> Self {
        self.alert = alert;
        self
    }

    /// The same refusal about the certificate at `position`.
    pub fn at(mut self, position: ChainIndex) -> Self {
        self.detail = self.detail.at(position);
        self
    }

    /// The same refusal, alert and evidence, for another reason.
    pub fn with_reason(mut self, reason: CertificateReason) -> Self {
        self.detail = self.detail.with_reason(reason);
        self
    }

    /// The same refusal over the OCSP response that came with `entry` of the
    /// chain.
    pub fn with_ocsp_position(mut self, entry: OcspIndex) -> Self {
        self.detail = self.detail.with_ocsp_position(entry);
        self
    }

    /// Which lists failed to establish status, when a CRL check was
    /// requested and none vouched for this certificate.
    pub fn crl_skips(&self) -> Option<&super::CrlSkips> {
        self.detail.crl_skips()
    }

    /// Why.
    pub fn reason(&self) -> &CertificateReason {
        self.detail.reason()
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
        self.detail.position()
    }

    /// The entry of the chain whose stapled OCSP response led to this, for
    /// [`PeerCertificates::ocsp_response`](super::PeerCertificates::ocsp_response).
    /// It differs from [`position`](Self::position) if a certificate was sent
    /// twice and the response came with the second one.
    pub fn ocsp_position(&self) -> Option<OcspIndex> {
        self.detail.ocsp_position()
    }

    /// The alert that tells the peer. Verifiers can choose different ones for
    /// the same reason: Windows calls a wrong usage `unsupported_certificate`,
    /// the built-in verification `bad_certificate`.
    pub fn alert(&self) -> AlertDescription {
        self.alert.for_abort()
    }

    /// The number that the events of `straumr-diagnostics` about the same judgement have, by
    /// which they can be found for a connection. Of a handshake that is the event
    /// `TlsPeerRefused`, and for this and any other check there can be some that say more. `None`
    /// if nobody was listening for events of that level, and for a refusal that no check has
    /// returned yet.
    pub fn judgement(&self) -> Option<straumr_base::ids::JudgementId> {
        self.detail.judgement()
    }

    /// The same refusal, as the outcome of this judgement and of no other. A verifier can
    /// give the one that it had from an earlier connection.
    pub(crate) fn of_judgement(mut self, number: Option<straumr_base::ids::JudgementId>) -> Self {
        self.detail = self.detail.of_judgement(number);
        self
    }

    /// The refusal said `internal_error` itself. A closure code, which is only
    /// sent as one, does not.
    pub(crate) fn chose_internal_error(&self) -> bool {
        self.alert == AlertDescription::InternalError
    }
}

impl From<CertificateReason> for CertificateError {
    fn from(reason: CertificateReason) -> Self {
        Self::new(reason)
    }
}

impl core::fmt::Debug for CertificateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut out = f.debug_struct("CertificateError");
        out.field("reason", self.detail.reason())
            .field("position", &self.detail.position())
            .field("ocsp_position", &self.detail.ocsp_position())
            .field("alert", &self.alert);
        if let Some(code) = self.platform_code() {
            out.field("platform", &code);
        }
        if let Some(number) = self.judgement() {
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
        write!(f, ": {}", self.detail.reason())
    }
}

impl core::error::Error for CertificateError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        self.detail.reason().source()
    }
}
impl straumr_base::QuotesNobody for CertificateError {}

/// What a [`CertificateVerifier`](super::CertificateVerifier) answers if it
/// does not accept. Either ends the handshake.
///
/// `?` turns the error of
/// [`verify_with`](super::PeerCertificates::verify_with) into the
/// right one of the two, with its reason. An [`AlertDescription`] converts into
/// a refusal that says no more than that alert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifierError {
    /// The peer's certificate is not acceptable. A refusal whose alert is
    /// `internal_error` is taken for [`Unavailable`](Self::Unavailable).
    Refused(CertificateError),
    /// The verifier could not find out, which says nothing about the
    /// certificate.
    Unavailable(VerifierUnavailable),
}

impl VerifierError {
    /// Settle the callback answer before the engine chooses a wire alert.
    /// A verifier choosing internal_error could not judge the peer. A
    /// closure code is a refusal even though the same byte replaces it.
    pub(crate) fn verdict(self) -> Error {
        match self {
            Self::Refused(refusal) if refusal.chose_internal_error() => {
                Error::VerifierUnavailable(VerifierUnavailable::answered(refusal))
            }
            Self::Refused(refusal) => Error::Certificate(refusal),
            Self::Unavailable(cause) => Error::VerifierUnavailable(cause),
        }
    }

    /// The verifier could not check the certificate, because of `cause`.
    pub fn unavailable(
        cause: impl Into<Box<dyn core::error::Error + Send + Sync + 'static>>,
    ) -> Self {
        Self::Unavailable(VerifierUnavailable::new(cause))
    }
}

impl From<straumr_pki::CertificateError> for VerifierError {
    fn from(refusal: straumr_pki::CertificateError) -> Self {
        Self::Refused(refusal.into())
    }
}

impl From<CertificateError> for VerifierError {
    fn from(refusal: CertificateError) -> Self {
        Self::Refused(refusal)
    }
}

impl From<CertificateReason> for VerifierError {
    fn from(reason: CertificateReason) -> Self {
        Self::Refused(reason.into())
    }
}

impl From<AlertDescription> for VerifierError {
    fn from(alert: AlertDescription) -> Self {
        let refusal = CertificateError::new(CertificateReason::Verifier { code: None });
        Self::Refused(refusal.with_alert(alert))
    }
}

/// A refused certificate stays refused. Anything else kept the check from being
/// made.
impl From<Error> for VerifierError {
    fn from(error: Error) -> Self {
        match error {
            Error::Certificate(refusal) => Self::Refused(refusal),
            Error::VerifierUnavailable(cause) => Self::Unavailable(cause),
            other => Self::unavailable(other),
        }
    }
}

impl core::fmt::Display for VerifierError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Unavailable(cause) => cause.fmt(f),
        }
    }
}

impl core::error::Error for VerifierError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Refused(refusal) => refusal.source(),
            Self::Unavailable(cause) => cause.source(),
        }
    }
}
impl straumr_base::QuotesNobody for VerifierError {}

/// A certificate verifier that could not check, and why.
///
/// Two of them are equal if they are the same failure, reported twice. Two
/// failures are different ones, whatever their causes say.
///
/// `Debug` shows the cause only if it is known to quote nothing. `source()`
/// gives it in any case.
#[derive(Clone)]
pub struct VerifierUnavailable(Why);

#[derive(Clone)]
enum Why {
    Failed(straumr_base::SharedCause),
    /// A refusal that chose `internal_error`.
    Answered(Arc<CertificateError>),
}

impl VerifierUnavailable {
    /// The verifier could not check because of `cause`.
    pub fn new(cause: impl Into<Box<dyn core::error::Error + Send + Sync + 'static>>) -> Self {
        Self(Why::Failed(straumr_base::SharedCause::from_error(cause)))
    }

    pub(crate) fn answered(refusal: CertificateError) -> Self {
        // A verifier may reuse a refusal across handshakes. Give each failure
        // its own identity even when the refusal shares its detail.
        Self(Why::Answered(Arc::new(refusal.of_judgement(None))))
    }

    /// What the verifier said, if it did not name a cause but refused with the
    /// alert `internal_error`. That refusal does not count as one, so it is no
    /// `source()` either: whatever fault it names is not established.
    pub fn answer(&self) -> Option<&CertificateError> {
        match &self.0 {
            Why::Failed(_) => None,
            Why::Answered(refusal) => Some(refusal),
        }
    }
}

impl PartialEq for VerifierUnavailable {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Why::Failed(one), Why::Failed(other)) => straumr_base::SharedCause::ptr_eq(one, other),
            (Why::Answered(one), Why::Answered(other)) => Arc::ptr_eq(one, other),
            _ => false,
        }
    }
}

impl Eq for VerifierUnavailable {}

impl core::fmt::Debug for VerifierUnavailable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut out = f.debug_struct("VerifierUnavailable");
        match &self.0 {
            Why::Failed(cause) => out.field("cause", &Shown::new(&**cause)),
            Why::Answered(refusal) => out.field("answer", refusal),
        };
        out.finish()
    }
}

impl core::fmt::Display for VerifierUnavailable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self.0 {
            Why::Failed(_) => "the certificate verifier could not check the peer",
            Why::Answered(_) => {
                "the certificate verifier could not check the peer: it answered internal_error"
            }
        })
    }
}

impl core::error::Error for VerifierUnavailable
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match &self.0 {
            Why::Failed(cause) => Some(&**cause),
            Why::Answered(_) => None,
        }
    }
}
impl straumr_base::QuotesNobody for VerifierUnavailable {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{tls::OcspCheckError, x509::CrlError};
    use alloc::{format, string::ToString as _, vec::Vec};
    use core::error::Error as _;
    use straumr_pki::OcspRefusal;

    const MARKER: &str = "hunter2";

    #[test]
    fn the_alert_sent_is_never_a_closure_and_has_one_spelling() {
        use AlertDescription as A;
        for (chosen, sent, unavailable) in [
            (A::InternalError, A::InternalError, true),
            (A::from_u8(80), A::InternalError, true),
            (A::CloseNotify, A::InternalError, false),
            (A::from_u8(0), A::InternalError, false),
            (A::UserCanceled, A::InternalError, false),
            (A::from_u8(90), A::InternalError, false),
            (A::from_u8(48), A::UnknownCa, false),
            (A::AccessDenied, A::AccessDenied, false),
        ] {
            let VerifierError::Refused(refusal) = VerifierError::from(chosen) else {
                panic!("an alert is a refusal until the handshake looks at it");
            };
            assert_eq!(refusal.alert(), sent, "{chosen:?}");
            assert_eq!(refusal.chose_internal_error(), unavailable, "{chosen:?}");
        }
        assert_eq!(
            VerifierError::from(A::from_u8(48)),
            VerifierError::from(A::UnknownCa)
        );
    }

    /// `?` keeps a refusal whole and makes no refusal of anything else.
    #[test]
    fn only_a_refusal_converts_into_one() {
        let refusal = CertificateError::new(CertificateReason::Purpose)
            .at(ChainIndex(1))
            .with_alert(AlertDescription::UnsupportedCertificate);
        assert_eq!(
            VerifierError::from(Error::Certificate(refusal.clone())),
            VerifierError::Refused(refusal)
        );
        let VerifierError::Unavailable(cause) = Error::NoVerificationTime.into() else {
            panic!("no time to check at is no fault of the certificate");
        };
        let named = cause.source().unwrap().downcast_ref::<Error>();
        assert_eq!(named, Some(&Error::NoVerificationTime));
        // Already one: not wrapped again.
        let again = VerifierError::from(Error::VerifierUnavailable(cause.clone()));
        assert_eq!(again, VerifierError::Unavailable(cause));
    }

    #[test]
    fn unavailable_verifiers_are_equal_only_to_themselves() {
        let fail = || VerifierUnavailable::new(std::io::Error::from_raw_os_error(5));
        let one = fail();
        assert_eq!(one, one.clone());
        assert_ne!(one, fail());
        let refusal = CertificateError::new(CertificateReason::Purpose)
            .with_alert(AlertDescription::InternalError);
        let answer = || VerifierUnavailable::answered(refusal.clone());
        let one = answer();
        assert_eq!(one, one.clone());
        assert_ne!(one, answer());
    }

    /// A cause of somebody else is there for whoever asks, and in no `Debug`.
    #[test]
    fn a_foreign_cause_is_not_printed() {
        let foreign: [Box<dyn core::error::Error + Send + Sync>; 2] = [
            MARKER.into(),
            std::io::Error::new(std::io::ErrorKind::TimedOut, MARKER).into(),
        ];
        for cause in foreign {
            let error = Error::VerifierUnavailable(VerifierUnavailable::new(cause));
            let said = format!("{error:?} {error}");
            assert!(!said.contains(MARKER), "{said}");
            assert!(format!("{}", error.source().unwrap()).contains(MARKER));
        }
        let known = VerifierUnavailable::new(Error::NoVerificationTime);
        assert!(format!("{known:?}").contains("NoVerificationTime"));
    }

    /// Each step of the chain says one thing, once.
    #[test]
    fn attempted_path_positions_remain_distinct() {
        for (index, entry) in [(0, 0), (1, 3)] {
            let error = Error::Certificate(
                CertificateError::new(CertificateReason::Expired)
                    .at(ChainIndex(index))
                    .with_ocsp_position(OcspIndex(entry)),
            );
            let text = format!("{error}");
            assert!(text.contains(&format!("certificate index {index}")));
            assert!(text.contains(&format!("OCSP entry index {entry}")));
            assert!(
                matches!(error.diagnostic(), crate::model::TlsFailure::Certificate { index: Some(i), ocsp_index: Some(j), .. } if (i.0,j.0) == (index,entry))
            );
        }
        assert!(
            !format!("{}", CertificateError::new(CertificateReason::Expired)).contains("index")
        );
    }

    #[test]
    fn a_chain_of_causes_repeats_nothing() {
        let chain = |error: &Error| {
            let mut said = Vec::new();
            let mut next: Option<&dyn core::error::Error> = Some(error);
            while let Some(error) = next {
                said.push(format!("{error}"));
                next = error.source();
            }
            said
        };
        let malformed = || crate::x509::Error::Der(straumr_crypto::der::Error::Truncated);
        let stale = CertificateReason::OcspResponse(OcspRefusal::Check(OcspCheckError::Stale));
        for (reason, length) in [
            (CertificateReason::Expired, 1),
            (CertificateReason::Malformed(None), 1),
            (CertificateReason::Malformed(Some(malformed())), 3),
            (CertificateReason::InvalidSignature(None), 1),
            // Of a key of another kind than the signature.
            (
                CertificateReason::InvalidSignature(Some(crate::x509::Error::KeyMismatch)),
                2,
            ),
            (
                CertificateReason::OcspResponse(OcspRefusal::Check(
                    OcspCheckError::ResponderSignature(crate::x509::Error::Rsa(
                        straumr_crypto::rsa::VerifyError::Verification,
                    )),
                )),
                5,
            ),
            (
                CertificateReason::RejectedIssuerCandidate(CertificateReason::Expired.into()),
                2,
            ),
            (stale, 3),
            (
                CertificateReason::OcspResponse(OcspRefusal::Responder(
                    CertificateReason::Revoked.into(),
                )),
                3,
            ),
            (
                CertificateReason::StapledCrl(CrlError::Invalid(malformed())),
                4,
            ),
        ] {
            let said = chain(&Error::Certificate(reason.into()));
            assert_eq!(said.len(), length, "{said:?}");
            for (i, line) in said.iter().enumerate() {
                assert!(!said[..i].iter().any(|s| s.contains(line)), "{said:?}");
            }
        }
    }

    #[test]
    fn configuration_and_verification_errors_keep_their_reasons() {
        use crate::{signature_registry::UnknownAlgorithm, tls, x509};
        use straumr_base::OperatorError;

        let name = tls::ReferenceNameError::InvalidDns;
        let config = tls::ConfigError::InvalidServerName(name);
        let line = OperatorError::new(&config).to_string();
        assert!(line.ends_with(": InvalidDns"), "{line}");

        let errors: [&dyn core::error::Error; 13] = [
            &tls::NotSigningKey,
            &tls::ManualSigner,
            &tls::LocalKeyRequired,
            &tls::IdentityError::KeyMismatch,
            &tls::SelfSignedError::ClockUnavailable,
            &tls::EmptyRoots,
            &crate::model::TlsWorkerFailure::Lost,
            &UnknownAlgorithm,
            &tls::KeyLogRefusal::Owner,
            &tls::CrlStore::new().add_all_pem("").err().unwrap(),
            &tls::CrlRefreshError::Count {
                index: crate::tls::CrlInputIndex(3),
            },
            &x509::Unverified::Unchecked(x509::Error::UnsupportedAlgorithm),
            &straumr_pki::issue::IssueError::Invalid(x509::Error::KeyMismatch),
        ];
        for error in errors {
            assert_eq!(format!("{:?}", Shown::new(error)), format!("{error:?}"));
        }
    }
}

/// What tests compare refusals with.
#[cfg(test)]
pub(crate) mod expect {
    use super::*;
    pub(crate) use crate::tls::OcspCheckError;
    pub(crate) use straumr_pki::CertificateError as Fault;
    pub(crate) use straumr_pki::CertificateReason as Reason;
    pub(crate) use straumr_pki::{OcspRefusal, PathLimit};
    /// The refusal of the peer's own certificate.
    pub(crate) fn refused(reason: CertificateReason) -> Error {
        Fault::positioned(reason, ChainIndex(0)).into()
    }

    /// The refusal over the response that came with `entry`.
    pub(crate) fn stapled(
        reason: CertificateReason,
        position: ChainIndex,
        entry: OcspIndex,
    ) -> Error {
        Fault::positioned(reason, position)
            .with_ocsp_position(entry)
            .into()
    }

    /// The refusal by a verifier that gave its alert and no more.
    pub(crate) fn by_alert(alert: AlertDescription) -> Error {
        let VerifierError::Refused(refusal) = alert.into() else {
            panic!("an alert is a refusal")
        };
        refusal.into()
    }

    /// The reason and the evidence, without the alert.
    #[track_caller]
    pub(crate) fn why<T>(result: Result<T, impl Into<Error>>) -> Fault {
        why_err(result.err().expect("the certificate was accepted").into())
    }

    #[track_caller]
    pub(crate) fn why_err(error: impl core::borrow::Borrow<Error>) -> Fault {
        let error = error.borrow();
        let refusal = error.certificate();
        let refusal = refusal.unwrap_or_else(|| panic!("no refusal: {error:?}"));
        refusal.detail.clone()
    }
}
