//! Issue complete CRLs.
use super::{IssueError, Issuer};
use crate::x509::crl::{check_window, crl_number_extension, encode_tbs_cert_list};
use crate::x509::extension::authority_key_identifier;
use crate::x509::fault::NameField;
use crate::x509::serial::IssuableNumber;
use crate::x509::{
    CertificateRevocationList, CrlNumber, Error, Fault, KeyUsageBit, ParseBudget, Prepared,
    RevocationReason, RevokedCertificate, SerialNumber, Time,
};
use alloc::vec::Vec;
use straumr_base::entropy::OsRng;
use straumr_crypto::der::encode_sequence;

/// A complete, numbered CRL bound to its issuing CA.
pub struct Crl<'a> {
    issuer: &'a Issuer<'a>,
    number: IssuableNumber,
    this: Time,
    next: Time,
    entries: Vec<RevokedCertificate>,
}
impl Issuer<'_> {
    /// Allocate a fresh number from the CA's persistent sequence.
    pub fn crl(&self, number: CrlNumber, this: Time, next: Time) -> Result<Crl<'_>, IssueError> {
        self.ca(KeyUsageBit::CrlSign)?;
        self.at(this)?;
        self.at(next)?;
        check_window(&this, Some(&next))?;
        Ok(Crl {
            issuer: self,
            number: number.for_issuance()?,
            this,
            next,
            entries: Vec::new(),
        })
    }
}
impl Crl<'_> {
    /// Lists an existing serial, even one too wide to issue here.
    /// Pass `None` to omit the reason.
    pub fn revoke(
        &mut self,
        serial: SerialNumber,
        revocation_date: Time,
        reason: Option<RevocationReason>,
    ) -> &mut Self {
        self.entries.push(RevokedCertificate {
            serial,
            revocation_date,
            reason,
        });
        self
    }
    pub fn sign(self) -> Result<CertificateRevocationList, IssueError> {
        let signer = self.issuer.signer();
        self.prepare()?.sign_with_rng(signer, &mut OsRng) // system source: Prepared::sign_with_rng accepts another
    }
    pub fn prepare(self) -> Result<Prepared<CertificateRevocationList, IssueError>, IssueError> {
        let cert = self.issuer.certificate();
        let algorithm = self.issuer.signer().algorithm();
        cert.subject().check_for_signing(NameField::Issuer)?;
        let records = self.entries.len();
        for entry in &self.entries {
            if !entry.serial.is_positive() {
                return Err(Error::Malformed(Fault::SerialZero).into());
            }
            if entry.revocation_date.unix_seconds() > self.this.unix_seconds() {
                return Err(IssueError::Validity);
            }
        }
        let tbs = encode_tbs_cert_list(
            cert.subject_der(),
            &self.this,
            Some(&self.next),
            &self.entries,
            &[
                crl_number_extension(self.number.magnitude()),
                authority_key_identifier(self.issuer.identifier()),
            ],
            &algorithm.algorithm_identifier(),
        )?;
        Ok(Prepared::new(
            tbs,
            algorithm,
            cert.decoded_key(),
            move |fields| {
                let der = encode_sequence(&fields);
                let budget = ParseBudget {
                    bytes: der.len(),
                    records,
                };
                CertificateRevocationList::from_der_with_budget(der, budget)
                    .map_err(IssueError::Crl)
            },
        )?)
    }
}
