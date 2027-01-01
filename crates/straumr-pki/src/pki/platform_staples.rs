//! The stapled OCSP responses on a path that a platform accepted by its own trust.
use super::error::{CertificateReason, Fault, PathLimit};
use super::revocation::{Pair, Staple};
use super::search::SignatureWork;
use super::{Judgement, Presentation};
use crate::model::StapleRejection;
use crate::signature_registry::SignaturePolicy;
use crate::x509::{Error, OcspCertStatus, OcspError};
use crate::{OcspCheckError, OcspCheckOptions};
use alloc::collections::BTreeMap;

/// The checks of one judgement. All of them debit one allowance of signatures, and what they
/// cannot make use of is told on one trail.
///
/// The verdicts on signers are not kept, as those of a search are. They are kept by the key of
/// the issuer, since there the names of a certificate and its issuer are the same bytes. A
/// platform need not see to that.
pub(crate) struct StapleChecks<'a> {
    work: SignatureWork,
    options: OcspCheckOptions<'a>,
    staples: BTreeMap<crate::OcspIndex, Staple>,
}

impl<'a> StapleChecks<'a> {
    /// Reads what the server stapled. `None` if that is nothing.
    pub(crate) fn of(
        sent: &Presentation<'_>,
        time: &'a crate::x509::Time,
        judgement: Judgement,
        policy: &'a SignaturePolicy,
    ) -> Option<Self> {
        let staples = sent.all_staples();
        (!staples.is_empty()).then(|| Self {
            work: SignatureWork::new(judgement),
            options: OcspCheckOptions::new(policy, time),
            staples,
        })
    }

    /// Fails if the response sent with `entry` says that the certificate of this `pair` is
    /// revoked, and if the allowance is used up: with more of the same a server could
    /// otherwise hide a revocation that it sent as well. One that establishes nothing is told
    /// and left to the platform. There is no `pair` if what it takes cannot be read.
    pub(crate) fn check(
        &mut self,
        entry: crate::OcspIndex,
        pair: Option<&Pair<'_>>,
    ) -> Result<(), Fault> {
        let Some(staple) = self.staples.get(&entry) else {
            return Ok(());
        };
        let position = staple.first;
        let cause = match (&staple.response, pair) {
            (Err(error), _) => of_response(error),
            (Ok(_), None) => StapleRejection::Certificate,
            (Ok(response), Some(pair)) => {
                let work = &mut self.work;
                let charge = || work.charge().map_err(Into::into);
                match response.check_pair(pair, &self.options, charge) {
                    Ok(verified) => match verified.status() {
                        OcspCertStatus::Good => return Ok(()),
                        OcspCertStatus::Revoked { .. } => {
                            let revoked = CertificateReason::Revoked;
                            return Err(Fault::stapled(revoked, position, entry));
                        }
                        OcspCertStatus::Unknown => StapleRejection::StatusUnknown,
                    },
                    Err(error) => of_check(&error)?,
                }
            }
        };
        self.work
            .staple_skipped(entry, position, pair.map(Pair::issuer_digest), cause);
        Ok(())
    }
}

#[cfg(test)]
impl StapleChecks<'_> {
    /// How many signatures were checked.
    pub(crate) fn spent(&self) -> usize {
        self.work.spent()
    }
}

fn of_response(error: &OcspError) -> StapleRejection {
    match error {
        OcspError::Unsuccessful(_) => StapleRejection::Unsuccessful,
        OcspError::Invalid(_)
        | OcspError::UnsupportedType(_)
        | OcspError::UnsupportedExtension(_)
        | OcspError::Row(..)
        | OcspError::Embedded(..)
        | OcspError::UnsupportedSingleExtension(..) => StapleRejection::Unreadable,
    }
}

fn of_check(error: &OcspCheckError) -> Result<StapleRejection, Fault> {
    Ok(match error {
        OcspCheckError::SignatureLimit => {
            return Err(CertificateReason::Limit(PathLimit::Signatures).into());
        }
        OcspCheckError::KeyPolicy
        | OcspCheckError::SignaturePolicy
        | OcspCheckError::X509(Error::UnsupportedAlgorithm) => StapleRejection::Algorithm,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustion_is_never_an_algorithm_skip() {
        assert_eq!(
            of_check(&OcspCheckError::SignatureLimit),
            Err(CertificateReason::Limit(PathLimit::Signatures).into())
        );
    }
}
