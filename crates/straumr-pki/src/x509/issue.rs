//! Authority for issuing documents. Trust in the issuer and allocation of
//! unique serial numbers remain with the application.
use super::*;
use crate::OcspCheckError;
use alloc::{boxed::Box, vec::Vec};
use straumr_base::entropy::OsRng;
use straumr_crypto::{keys::AnyPublicKey, rng::CryptoRng, signature::Signature};

type Assemble<D, E> = Box<dyn FnOnce(Vec<u8>) -> Result<D, E> + Send + Sync>;

/// Immutable input to a local or external signer. The key and algorithm
/// used for verification are fixed before the bytes become available.
pub struct Prepared<D, E = Error> {
    tbs: Vec<u8>,
    algorithm: SignatureAlgorithm,
    key: AnyPublicKey,
    assemble: Assemble<D, E>,
}

impl<D, E: From<Error>> Prepared<D, E> {
    pub(super) fn new(
        tbs: Vec<u8>,
        algorithm: SignatureAlgorithm,
        key: &AnyPublicKey,
        assemble: impl FnOnce(Vec<u8>) -> Result<D, E> + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        signer::check_issuance(algorithm)?;
        algorithm.with_key(key).map_err(|_| Error::KeyMismatch)?;
        Ok(Self {
            tbs,
            algorithm,
            key: key.clone(),
            assemble: Box::new(assemble),
        })
    }

    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// Verify before assembling the document, including for external signers.
    pub fn finish(self, signature: &[u8]) -> Result<D, E> {
        if signature.is_empty() {
            return Err(Error::Malformed(Fault::EmptySignature).into());
        }
        self.algorithm
            .with_key(&self.key)
            .map_err(|_| Error::KeyMismatch)?
            .verify(&self.tbs, Signature(signature))
            .map_err(Error::from)?;
        (self.assemble)(signed::signed_fields(
            self.tbs,
            &self.algorithm.algorithm_identifier(),
            signature,
        ))
    }

    pub fn sign_with_rng(self, signer: &CertSigner<'_>, rng: &mut impl CryptoRng) -> Result<D, E> {
        if !cert::certifies(&self.key, &signer.public_key()) {
            return Err(Error::KeyMismatch.into());
        }
        let signature = signer.sign_as(self.algorithm, self.tbs(), rng)?;
        self.finish(&signature)
    }
}

/// A refusal during local issuance. These decisions are independent of the
/// relying party's trust store and signature strength policy.
#[derive(Debug)]
#[non_exhaustive]
pub enum IssueError {
    Invalid(Error),
    Crl(CrlError),
    Ocsp(OcspError),
    Responder(OcspCheckError),
    NotCa,
    Usage,
    Identifier,
    /// A date outside the validity of the issuer's certificate, or a revocation that is
    /// later than the list or the response that tells of it.
    Validity,
    PathLength,
    /// The names of the subject are outside the constraints of the issuer, or an extension
    /// that constrains is not one that this subject may carry.
    Constraints,
    WrongIssuer,
}
impl From<Error> for IssueError {
    fn from(e: Error) -> Self {
        Self::Invalid(e)
    }
}
impl core::fmt::Display for IssueError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Invalid(_) => "invalid document or signature",
            Self::Crl(_) => "invalid issued CRL",
            Self::Ocsp(_) => "invalid issued OCSP response",
            Self::Responder(_) => "unauthorized OCSP responder",
            Self::NotCa => "certificate does not designate a CA",
            Self::Usage => "key usage does not permit this operation",
            Self::Identifier => "inconsistent key identifier",
            Self::Validity => "time outside issuer validity or later than the document",
            Self::PathLength => "issuer path length exceeded",
            Self::Constraints => "issuer or subject constraints violated",
            Self::WrongIssuer => "certificate belongs to another issuer",
        })
    }
}
impl core::error::Error for IssueError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Invalid(e) => Some(e),
            Self::Crl(e) => Some(e),
            Self::Ocsp(e) => Some(e),
            Self::Responder(e) => Some(e),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for IssueError {}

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
    pub(super) fn ca(&self, bit: KeyUsageBit) -> Result<Option<u32>, IssueError> {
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
        if !cert::certifies(profile.key, &signer.public_key()) {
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

/// The subject and the grant. There is no field for the issuer's name.
pub struct Profile<'a> {
    pub(super) subject: &'a dyn ToName,
    pub(super) key: &'a AnyPublicKey,
    pub(super) validity: &'a Validity,
    pub(super) serial: SerialNumber,
    pub(super) extensions: Vec<Extension>,
}
impl<'a> Profile<'a> {
    pub fn new(
        subject: &'a dyn ToName,
        key: &'a AnyPublicKey,
        validity: &'a Validity,
        serial: impl Into<SerialNumber>,
        role: DeclaredRole,
    ) -> Self {
        Self::from_extensions(
            subject,
            key,
            validity,
            serial,
            &[extension::basic_constraints(role)],
        )
    }
    /// Read the grant from extensions. An omitted basicConstraints means
    /// end entity. The same issuance checks apply to caller-encoded DER.
    pub fn from_extensions(
        subject: &'a dyn ToName,
        key: &'a AnyPublicKey,
        validity: &'a Validity,
        serial: impl Into<SerialNumber>,
        extensions: &[Extension],
    ) -> Self {
        Self {
            subject,
            key,
            validity,
            serial: serial.into(),
            extensions: extensions.to_vec(),
        }
    }
    pub fn with_names(mut self, names: &[GeneralName]) -> Result<Self, Error> {
        ParseLimit::Hosts.check(names.len())?;
        if !names.is_empty() {
            let mut san = extension::subject_alt_name(names)?;
            san.critical = self.subject.to_name()?.is_empty();
            self.extensions.push(san);
        }
        Ok(self)
    }
    pub fn from_request(
        request: AuthorizedRequest<'a>,
        validity: &'a Validity,
        serial: impl Into<SerialNumber>,
    ) -> Result<Self, Error> {
        let grant = request.grant();
        Self::new(
            grant.subject(),
            grant.public_key(),
            validity,
            serial,
            grant.role(),
        )
        .with_names(grant.alt_names())
    }
}
