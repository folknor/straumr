use super::Unsigned;
use crate::x509::crl::{check_window, crl_number_extension, encode_tbs_cert_list};
use crate::x509::extension::authority_key_identifier;
use crate::x509::fault::{NameField, NameRule};
use crate::x509::serial::IssuableNumber;
use crate::x509::signer::check_issuance;
use crate::x509::{
    CertSigner, CertificateRevocationList, CrlError, CrlNumber, Error, KeyIdentifier, Name,
    ParseBudget, RevocationReason, RevokedCertificate, SerialNumber, SignatureAlgorithm, Time,
    ToName,
};
use alloc::vec::Vec;
use straumr_base::entropy::OsRng;
use straumr_crypto::{der::encode_sequence, rng::CryptoRng};

/// A complete list under any name, for any time.
pub struct CrlFixture {
    issuer: Name,
    this_update: Time,
    next_update: Option<Time>,
    entries: Vec<RevokedCertificate>,
    crl_number: IssuableNumber,
}

impl CrlFixture {
    pub fn new(
        issuer: &dyn ToName,
        crl_number: CrlNumber,
        this_update: Time,
        next_update: Time,
    ) -> Result<Self, Error> {
        let issuer = issuer.to_field(NameField::Issuer)?;
        if issuer.is_empty() {
            return Err(NameField::Issuer.breaks(NameRule::Empty));
        }
        issuer.check_for_signing(NameField::Issuer)?;
        check_window(&this_update, Some(&next_update))?;
        Ok(CrlFixture {
            issuer,
            this_update,
            next_update: Some(next_update),
            entries: Vec::new(),
            crl_number: crl_number.for_issuance()?,
        })
    }

    pub fn undated(mut self) -> Self {
        self.next_update = None;
        self
    }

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

    pub fn sign(self, signer: &CertSigner<'_>) -> Result<CertificateRevocationList, CrlError> {
        // system source: `sign_with_rng` takes another
        self.sign_with_rng(signer, &mut OsRng)
    }

    pub fn sign_with_rng(
        self,
        signer: &CertSigner<'_>,
        rng: &mut impl CryptoRng,
    ) -> Result<CertificateRevocationList, CrlError> {
        let identifier = KeyIdentifier::of(&signer.public_key())?;
        let prepared = self.prepare(signer.algorithm(), &identifier)?;
        prepared.sign_with_rng(signer, rng)
    }

    pub fn prepare(
        self,
        sig_alg: SignatureAlgorithm,
        issuer_ski: &KeyIdentifier,
    ) -> Result<Unsigned<CertificateRevocationList, CrlError>, Error> {
        check_issuance(sig_alg)?;
        let algid = sig_alg.algorithm_identifier();
        let tbs = encode_tbs_cert_list(
            self.issuer.encoded(),
            &self.this_update,
            self.next_update.as_ref(),
            &self.entries,
            &[
                crl_number_extension(self.crl_number.magnitude()),
                authority_key_identifier(issuer_ski),
            ],
            &algid,
        )?;
        let records = self.entries.len();
        Ok(Unsigned::new(tbs, sig_alg, move |fields| {
            let der = encode_sequence(&fields);
            let budget = ParseBudget {
                bytes: der.len(),
                records,
            };
            CertificateRevocationList::from_der_with_budget(der, budget)
        }))
    }
}
