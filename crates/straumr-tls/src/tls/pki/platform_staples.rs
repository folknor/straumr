//! The stapled OCSP responses on a path that a platform accepted by its own trust.
use super::error::{CertificateReason, Fault, PathLimit};
use super::revocation::{Pair, Staple};
use super::search::SignatureWork;
use crate::signature_registry::SignaturePolicy;
use crate::system::Server;
use crate::x509::{
    Error, OcspCertStatus, OcspCheckOptions, OcspError, OcspResponse, ocsp::OcspCheckError,
};
use alloc::vec::Vec;
use straumr_diagnostics::StapleRejection;

/// The checks of one judgement. All of them debit one allowance of signatures, and what they
/// cannot make use of is told on one trail.
///
/// The verdicts on signers are not kept, as those of a search are. They are kept by the key of
/// the issuer, since there the names of a certificate and its issuer are the same bytes. A
/// platform need not see to that.
pub(crate) struct StapleChecks<'a> {
    work: SignatureWork,
    options: OcspCheckOptions<'a>,
    staples: Vec<Staple>,
}

impl<'a> StapleChecks<'a> {
    /// Reads what the server stapled. `None` if that is nothing.
    pub(crate) fn of(server: &Server<'a>, policy: &'a SignaturePolicy) -> Option<Self> {
        let staples: Vec<_> = server
            .staples()
            .iter()
            .enumerate()
            .filter_map(|(entry, staple)| {
                let response = OcspResponse::from_der(staple.clone()?);
                Some(Staple { entry, response })
            })
            .collect();
        (!staples.is_empty()).then(|| Self {
            work: SignatureWork::new(server.judgement()),
            options: OcspCheckOptions::new(policy, server.time().instant()),
            staples,
        })
    }

    /// Fails if the response sent with `entry` says that the certificate of this `pair` is
    /// revoked, and if the allowance is used up: with more of the same a server could
    /// otherwise hide a revocation that it sent as well. One that establishes nothing is told
    /// and left to the platform. There is no `pair` if what it takes cannot be read.
    ///
    /// `position` is where the server sent the certificate first.
    pub(crate) fn check(
        &mut self,
        entry: usize,
        position: usize,
        pair: Option<&Pair<'_>>,
    ) -> Result<(), Fault> {
        let Some(staple) = self.staples.iter().find(|staple| staple.entry == entry) else {
            return Ok(());
        };
        let cause = match (&staple.response, pair) {
            (Err(error), _) => of_response(error),
            (Ok(_), None) => StapleRejection::Certificate,
            (Ok(response), Some(pair)) => {
                let work = &mut self.work;
                // A charge fails for nothing else.
                let charge = || work.charge().map_err(|_| OcspCheckError::SignatureLimit);
                match response.check_pair(pair, &self.options, charge) {
                    Ok(verified) => match verified.status() {
                        OcspCertStatus::Good => return Ok(()),
                        OcspCertStatus::Revoked { .. } => {
                            let revoked = CertificateReason::Revoked;
                            return Err(Fault::stapled(revoked, position, entry));
                        }
                        OcspCertStatus::Unknown => StapleRejection::StatusUnknown,
                    },
                    Err(OcspCheckError::SignatureLimit) => {
                        return Err(CertificateReason::Limit(PathLimit::Signatures).into());
                    }
                    Err(error) => of_check(&error),
                }
            }
        };
        self.work.staple_skipped(entry, cause);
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
        | OcspError::UnsupportedSingleExtension(_) => StapleRejection::Unreadable,
    }
}

fn of_check(error: &OcspCheckError) -> StapleRejection {
    match error {
        OcspCheckError::SignaturePolicy
        | OcspCheckError::SignatureLimit
        | OcspCheckError::X509(Error::UnsupportedAlgorithm) => StapleRejection::Algorithm,
        OcspCheckError::InvalidSignature(_) => StapleRejection::Signature,
        // What is left to read once there is a pair are the certificates in the response.
        OcspCheckError::X509(_)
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
        // No nonce is asked for.
        OcspCheckError::NonceMissing
        | OcspCheckError::InvalidNonce(_)
        | OcspCheckError::NonceMismatch => StapleRejection::Unreadable,
    }
}
