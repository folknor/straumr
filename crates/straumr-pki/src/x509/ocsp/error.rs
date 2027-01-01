//! Why there is no response, or nothing to be had from it.
use crate::x509::{Error, UnsupportedExtension};
use alloc::sync::Arc;
use straumr_crypto::der::{Oid, OidBuf};

byte_enum! {
    /// What a responder says that refused or could not produce a status: an
    /// `OCSPResponseStatus` (RFC 6960 §4.2.1) other than `successful` (0), which is the only
    /// one with a response beside it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum OcspErrorStatus {
        /// `malformedRequest` (1).
        MalformedRequest = 1,
        /// `internalError` (2).
        InternalError = 2,
        /// `tryLater` (3).
        TryLater = 3,
        /// `sigRequired` (5) - value 4 is unassigned per the ASN.1 module.
        SigRequired = 5,
        /// `unauthorized` (6).
        Unauthorized = 6,
    }

    /// Rejects values outside `{1,2,3,5,6}` (4 is reserved).
    pub(super) fn from_u8
}

/// Position of a delegated responder certificate in a BasicOCSPResponse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedIndex(pub usize);
impl core::fmt::Display for EmbeddedIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

/// The `responseType` of a response that is no `BasicOCSPResponse`. Inspect its identifier
/// explicitly: it is the responder's choice, so diagnostic formatting leaves it out.
#[derive(Clone, PartialEq, Eq)]
pub struct OcspResponseType(pub(super) Arc<OidBuf>);

impl OcspResponseType {
    /// Its object identifier.
    pub fn oid(&self) -> Oid<'_> {
        self.0.as_oid()
    }
}

impl core::fmt::Debug for OcspResponseType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OcspResponseType")
    }
}

/// Why there is no [`OcspResponse`](super::OcspResponse) to be had from what a responder sent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OcspError {
    /// It is malformed, or has more than this crate reads.
    Invalid(Error),
    /// The responder gave this error in place of a status. Nobody signs such an
    /// answer.
    Unsuccessful(OcspErrorStatus),
    /// It is a response of another type than `id-pkix-ocsp-basic`, the only one there is in
    /// RFC 6960.
    UnsupportedType(OcspResponseType),
    /// The response has a critical extension that this crate does not know.
    UnsupportedExtension(UnsupportedExtension),
    /// One of its rows has a critical extension. Any would qualify the status there, and this
    /// crate acts on none. That goes for a nonce as well, which belongs to the response.
    UnsupportedSingleExtension(usize, UnsupportedExtension),
    /// Zero-based position of a malformed SingleResponse.
    Row(usize, Error),
    /// Zero-based position of a malformed embedded certificate.
    Embedded(EmbeddedIndex, Error),
}

impl From<Error> for OcspError {
    fn from(error: Error) -> Self {
        Self::Invalid(error)
    }
}

impl From<straumr_crypto::der::Error> for OcspError {
    fn from(error: straumr_crypto::der::Error) -> Self {
        Self::Invalid(error.into())
    }
}

impl core::fmt::Display for OcspError {
    /// Nobody has signed what an unsuccessful answer says, and the identifiers are the
    /// responder's own choice, so they are left out.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Invalid(_) => "the OCSP response cannot be read",
            Self::Unsuccessful(status) => match status {
                OcspErrorStatus::MalformedRequest => {
                    "the OCSP responder reports a malformed request"
                }
                OcspErrorStatus::InternalError => "the OCSP responder reports an internal error",
                OcspErrorStatus::TryLater => "the OCSP responder asks to try again later",
                OcspErrorStatus::SigRequired => "the OCSP responder asks for a signed request",
                OcspErrorStatus::Unauthorized => {
                    "the OCSP responder reports that the request is not authorized"
                }
            },
            Self::UnsupportedType(_) => "unsupported type of OCSP response",
            Self::UnsupportedExtension(_) => "unsupported critical extension in the OCSP response",
            Self::UnsupportedSingleExtension(index, _) => {
                return write!(f, "unsupported critical extension in OCSP row {index}");
            }
            Self::Row(index, _) => return write!(f, "cannot read OCSP row {index}"),
            Self::Embedded(index, _) => return write!(f, "cannot read OCSP certificate {index}"),
        })
    }
}

impl core::error::Error for OcspError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Invalid(error) | Self::Row(_, error) | Self::Embedded(_, error) => Some(error),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for OcspError {}
