//! Why nothing was issued.
use crate::OcspCheckError;
use crate::x509::{CrlError, Error, OcspError};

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
