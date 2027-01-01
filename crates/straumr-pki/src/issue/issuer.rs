//! Who issues, and what its certificate permits it to.
use super::{IssueError, Profile};
use crate::x509::cert::certifies;
use crate::x509::{
    CaStatus, CertSigner, Certificate, Error, KeyIdentifier, KeyUsageBit, Prepared, Time,
};
use straumr_base::entropy::OsRng;
use straumr_crypto::rng::CryptoRng;

/// A signing identity. Construction proves a key match, not trust. Each
/// operation checks the particular authority it requires.
pub struct Issuer<'a> {
    certificate: Certificate,
    signer: CertSigner<'a>,
    identifier: KeyIdentifier,
}
impl<'a> Issuer<'a> {
    pub fn from_certificate(
        certificate: &Certificate,
        signer: CertSigner<'a>,
    ) -> Result<Self, IssueError> {
        if !certificate.subject_public_key_matches(&signer.public_key()) {
            return Err(Error::KeyMismatch.into());
        }
        signer
            .algorithm()
            .with_key(certificate.decoded_key())
            .map_err(|_| Error::KeyMismatch)?;
        let identifier = certificate
            .subject_key_identifier()?
            .unwrap_or_else(|| KeyIdentifier::from_bits(certificate.subject_public_key_bits()));
        Ok(Self {
            certificate: certificate.clone(),
            signer,
            identifier,
        })
    }

    pub fn certificate(&self) -> &Certificate {
        &self.certificate
    }
    pub(super) fn identifier(&self) -> &KeyIdentifier {
        &self.identifier
    }
    pub(super) fn signer(&self) -> &CertSigner<'a> {
        &self.signer
    }

    pub(super) fn at(&self, time: Time) -> Result<(), IssueError> {
        self.certificate
            .validity()
            .check(&time)
            .map_err(|_| IssueError::Validity)
    }
    pub(super) fn ca(
        &self,
        bit: KeyUsageBit,
    ) -> Result<Option<crate::x509::CertificateCount>, IssueError> {
        let CaStatus::Ca { path_len } = self.certificate.ca_status() else {
            return Err(IssueError::NotCa);
        };
        if !self.certificate.key_usage().is_set(bit) {
            return Err(IssueError::Usage);
        }
        Ok(path_len)
    }

    /// Bootstrap a root or a self-signed end entity. The profile's public
    /// key must belong to this signer.
    pub fn self_signed(
        signer: CertSigner<'a>,
        profile: Profile<'_>,
    ) -> Result<Certificate, IssueError> {
        Self::prepare_self_signed(&signer, profile)?.sign_with_rng(&signer, &mut OsRng) // system source: Prepared::sign_with_rng accepts another
    }
    pub fn prepare_self_signed(
        signer: &CertSigner<'_>,
        profile: Profile<'_>,
    ) -> Result<Prepared<Certificate, IssueError>, IssueError> {
        if !certifies(profile.key, &signer.public_key()) {
            return Err(Error::KeyMismatch.into());
        }
        profile.prepare(None, signer.algorithm())
    }
    pub fn issue(&self, profile: Profile<'_>) -> Result<Certificate, IssueError> {
        self.issue_with_rng(profile, &mut OsRng) // system source: issue_with_rng accepts another
    }
    pub fn issue_with_rng(
        &self,
        profile: Profile<'_>,
        rng: &mut impl CryptoRng,
    ) -> Result<Certificate, IssueError> {
        self.prepare(profile)?.sign_with_rng(&self.signer, rng)
    }
    pub fn prepare(
        &self,
        profile: Profile<'_>,
    ) -> Result<Prepared<Certificate, IssueError>, IssueError> {
        profile.prepare(Some(self), self.signer.algorithm())
    }
}
