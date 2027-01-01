//! Why a document could not be read, checked or written.
use super::{Fault, MAX_SCTS, extension, fault, limits};
use alloc::sync::Arc;
use straumr_crypto::der::{Oid, OidBuf};

/// Document error retaining unknown public key identifiers for inspection.
pub type Error = DocumentError<straumr_crypto::keys::UnknownOid>;
/// What an event may retain of a document failure.
pub type ReportedError = DocumentError<Redacted>;
/// The identifier is withheld from events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Redacted;

/// Errors from X.509 encoding, parsing, and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DocumentError<I> {
    /// A DER/PEM decoding error.
    Der(straumr_crypto::der::Error),
    /// A public key failed validation.
    RsaKey(straumr_crypto::rsa::Error),
    EcKey(straumr_crypto::ec::Error),
    MlDsaKey(straumr_crypto::mldsa::Error),
    /// Signature decoding and verification.
    Rsa(straumr_crypto::rsa::VerifyError),
    EcSignature(straumr_crypto::ec::SignatureError),
    Ec(straumr_crypto::ec::VerificationFailed),
    MlDsa(straumr_crypto::mldsa::VerifyError),
    /// Local signing or generation.
    EcdsaSigning(straumr_crypto::rng::NonceExhausted),
    RsaSigning(straumr_crypto::rsa::SignError),
    RsaGeneration(straumr_crypto::rsa::GenerationError),
    MlDsaSigning(straumr_crypto::mldsa::SignError),
    /// The entropy source failed or the generator required reseeding.
    Entropy(straumr_crypto::rng::RngError),
    /// Every candidate for an EC private key was outside the scalar range.
    ScalarExhausted,
    /// An algorithm or a kind of key that this crate does not support.
    UnsupportedAlgorithm,
    /// Unknown public key algorithm in SubjectPublicKeyInfo.
    UnknownKeyAlgorithm(I),
    /// Unknown named curve in SubjectPublicKeyInfo.
    UnknownKeyCurve(I),
    /// The PSS identifier requires unsupported parameters, including implicit SHA-1 defaults.
    UnsupportedPssParameters,
    /// A key for agreement cannot sign a document.
    NotSigningKey,
    /// A blank component supplied to the distinguished name builder.
    BlankNamePart(fault::NameField),
    /// This key cannot produce a signature with these parameters.
    KeyMismatch,
    /// The [`SignaturePolicy`](crate::signature_registry::SignaturePolicy) does not permit
    /// this signature algorithm. The signature was not checked.
    DisallowedAlgorithm,
    /// The [`SignaturePolicy`](crate::signature_registry::SignaturePolicy) does not permit a
    /// key of this kind or size. No signature was checked with it.
    DisallowedKey,
    /// A certificate, a request, a CRL, an OCSP response or a list of SCTs, or what was given
    /// to write one from, breaks this rule. A failure of the DER reader is [`Der`](Self::Der). Some rules here are
    /// of DER too, where the reader of the structure checks them.
    Malformed(Fault),
    /// It has more entries of a kind than this crate reads, which says nothing
    /// about whether it is sound. Extension lists report [`Self::ExtensionLimit`]
    /// so the caller also knows which list and which entry exceeded the bound.
    LimitExceeded(ParseLimit),
    /// The document is larger than the reader takes, which says nothing about whether it is
    /// sound.
    DocumentLimit(DocumentLimit),
    /// The first excess extension, by enclosing field and zero-based index.
    ExtensionLimit(fault::ExtensionsField, usize),
    /// There is a name that this crate does not read: one with an attribute whose
    /// value is of another type than it knows, or an `otherName`, `x400Address`,
    /// `ediPartyName` or `registeredID` in a list of names that is to be returned
    /// whole, as
    /// [`CertificationRequest::requested_alt_names`](super::CertificationRequest::requested_alt_names)
    /// does. That says nothing about whether the rest is sound either.
    UnsupportedName,
}

impl Error {
    /// Preserve the precise fault but no peer-chosen identifier.
    pub fn reported(&self) -> ReportedError {
        match self {
            Self::Der(a) => ReportedError::Der(*a),
            Self::RsaKey(a) => ReportedError::RsaKey(*a),
            Self::EcKey(a) => ReportedError::EcKey(*a),
            Self::MlDsaKey(a) => ReportedError::MlDsaKey(*a),
            Self::Rsa(a) => ReportedError::Rsa(*a),
            Self::EcSignature(a) => ReportedError::EcSignature(*a),
            Self::Ec(a) => ReportedError::Ec(*a),
            Self::MlDsa(a) => ReportedError::MlDsa(*a),
            Self::EcdsaSigning(a) => ReportedError::EcdsaSigning(*a),
            Self::RsaSigning(a) => ReportedError::RsaSigning(*a),
            Self::RsaGeneration(a) => ReportedError::RsaGeneration(*a),
            Self::MlDsaSigning(a) => ReportedError::MlDsaSigning(*a),
            Self::Entropy(a) => ReportedError::Entropy(*a),
            Self::ScalarExhausted => ReportedError::ScalarExhausted,
            Self::UnsupportedAlgorithm => ReportedError::UnsupportedAlgorithm,
            Self::UnknownKeyAlgorithm(_) => ReportedError::UnknownKeyAlgorithm(Redacted),
            Self::UnknownKeyCurve(_) => ReportedError::UnknownKeyCurve(Redacted),
            Self::UnsupportedPssParameters => ReportedError::UnsupportedPssParameters,
            Self::NotSigningKey => ReportedError::NotSigningKey,
            Self::BlankNamePart(a) => ReportedError::BlankNamePart(*a),
            Self::KeyMismatch => ReportedError::KeyMismatch,
            Self::DisallowedAlgorithm => ReportedError::DisallowedAlgorithm,
            Self::DisallowedKey => ReportedError::DisallowedKey,
            Self::Malformed(a) => ReportedError::Malformed(*a),
            Self::LimitExceeded(a) => ReportedError::LimitExceeded(*a),
            Self::DocumentLimit(a) => ReportedError::DocumentLimit(*a),
            Self::ExtensionLimit(a, b) => ReportedError::ExtensionLimit(*a, *b),
            Self::UnsupportedName => ReportedError::UnsupportedName,
        }
    }
}

/// The allowance that a document exceeds, each with its maximum. A caller sets that of a CRL or an
/// OCSP response with a [`ParseBudget`](super::ParseBudget).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentLimit {
    /// The bytes of the DER.
    DerBytes(usize),
    /// The bytes of the PEM text around it.
    PemBytes(usize),
    /// The entries of a CRL, or the rows and certificates of an OCSP response together.
    Records(usize),
}

/// A bound on what this crate reads of one certificate, request, CRL, OCSP response or list
/// of SCTs. [`max`](Self::max) has the number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseLimit {
    /// Extensions in one list: of a certificate or a request, of a CRL or one of its
    /// entries, of an OCSP response or one of its rows. Exceeding this bound
    /// gives [`Error::ExtensionLimit`].
    Extensions,
    /// Entries of `certificatePolicies`.
    CertificatePolicies,
    /// Pairs of `policyMappings`.
    PolicyMappings,
    /// Host inputs to a certificate or request, including duplicates.
    Hosts,
    /// Entries of a list of signed certificate timestamps, [`MAX_SCTS`].
    Scts,
}

impl ParseLimit {
    pub(crate) fn check(self, count: usize) -> Result<(), Error> {
        if count > self.max() {
            return Err(Error::LimitExceeded(self));
        }
        Ok(())
    }

    /// The most entries that are read.
    ///
    /// ```
    /// use straumr_pki::x509::{MAX_SCTS, ParseLimit};
    ///
    /// assert_eq!(ParseLimit::Scts.max(), MAX_SCTS);
    /// assert_eq!(ParseLimit::Extensions.max(), 64);
    /// assert_eq!(ParseLimit::CertificatePolicies.max(), 256);
    /// assert_eq!(ParseLimit::PolicyMappings.max(), 256);
    /// ```
    #[must_use]
    pub const fn max(self) -> usize {
        match self {
            Self::Extensions => extension::MAX_EXTENSIONS,
            Self::CertificatePolicies | Self::PolicyMappings => limits::POLICY_ENTRIES,
            Self::Hosts => limits::HOSTS,
            Self::Scts => MAX_SCTS,
        }
    }
}

impl From<straumr_crypto::der::Error> for Error {
    fn from(e: straumr_crypto::der::Error) -> Self {
        Error::Der(e)
    }
}

/// A lack of randomness is [`Error::Entropy`] for every kind of key.
impl From<straumr_crypto::rsa::SignError> for Error {
    fn from(e: straumr_crypto::rsa::SignError) -> Self {
        match e {
            straumr_crypto::rsa::SignError::Entropy(cause) => Error::Entropy(cause),
            cause => Error::RsaSigning(cause),
        }
    }
}

impl From<straumr_crypto::rsa::GenerationError> for Error {
    fn from(e: straumr_crypto::rsa::GenerationError) -> Self {
        match e {
            straumr_crypto::rsa::GenerationError::Entropy(cause) => Error::Entropy(cause),
            cause => Error::RsaGeneration(cause),
        }
    }
}

/// The key of a certificate, a request or a CRL's issuer is part of the X.509 structure, so
/// what is wrong with it keeps its category and its cause.
impl From<straumr_crypto::keys::PublicKeyError> for Error {
    fn from(e: straumr_crypto::keys::PublicKeyError) -> Self {
        use straumr_crypto::keys::PublicKeyError;
        match e {
            PublicKeyError::Der(cause) => Error::Der(cause),
            PublicKeyError::Rsa(cause) => Error::RsaKey(cause),
            PublicKeyError::Ec(cause) => Error::EcKey(cause),
            PublicKeyError::MlDsa(cause) => Error::MlDsaKey(cause),
            PublicKeyError::PssAlgorithm => Error::UnsupportedPssParameters,
            PublicKeyError::UnknownAlgorithm(oid) => Error::UnknownKeyAlgorithm(oid),
            PublicKeyError::UnknownCurve(oid) => Error::UnknownKeyCurve(oid),
            PublicKeyError::UnsupportedAlgorithm => Error::UnsupportedAlgorithm,
            PublicKeyError::PssParameters(rule) => fault::PssField::PublicKey.breaks(rule),
            PublicKeyError::X25519Length => Error::Malformed(Fault::X25519KeyLength),
        }
    }
}

impl<I> core::fmt::Display for DocumentError<I> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Der(_) => f.write_str("the X.509 structure cannot be read"),
            Self::ScalarExhausted => f.write_str("EC key generation exhausted its scalar draws"),
            Self::Entropy(_) => f.write_str("randomness unavailable for the X.509 operation"),
            Self::EcdsaSigning(_) | Self::Ec(_) | Self::EcKey(_) | Self::EcSignature(_) => {
                f.write_str("an elliptic curve key or signature cannot be used")
            }
            Self::Rsa(_) | Self::RsaKey(_) | Self::RsaSigning(_) | Self::RsaGeneration(_) => {
                f.write_str("an RSA key or signature cannot be used")
            }
            Self::MlDsa(_) | Self::MlDsaKey(_) | Self::MlDsaSigning(_) => {
                f.write_str("an ML-DSA key or signature cannot be used")
            }
            Self::NotSigningKey => f.write_str("the key cannot sign documents"),
            Self::BlankNamePart(field) => write!(f, "{field} has a part that is blank"),
            Self::UnsupportedPssParameters => {
                f.write_str("the RSA-PSS parameters are not supported")
            }
            Self::UnknownKeyAlgorithm(_) => f.write_str("unknown X.509 public key algorithm"),
            Self::UnknownKeyCurve(_) => f.write_str("unknown X.509 public key curve"),
            Self::UnsupportedAlgorithm => {
                f.write_str("the algorithm or the kind of key is not supported")
            }
            Self::DisallowedAlgorithm => {
                f.write_str("the signature policy does not permit the signature algorithm")
            }
            Self::KeyMismatch => f.write_str("signature algorithm does not fit the key"),
            Self::DisallowedKey => f.write_str("the signature policy does not permit the key"),
            Self::Malformed(fault) => core::fmt::Display::fmt(fault, f),
            Self::DocumentLimit(limit) => {
                let (max, unit) = match limit {
                    DocumentLimit::DerBytes(max) => (max, "bytes of DER"),
                    DocumentLimit::PemBytes(max) => (max, "bytes of PEM"),
                    DocumentLimit::Records(max) => (max, "records"),
                };
                write!(f, "the document has more than {max} {unit}")
            }
            Self::ExtensionLimit(field, index) => write!(
                f,
                "extension {index} in {field:?} exceeds the limit of {}",
                ParseLimit::Extensions.max()
            ),
            Self::LimitExceeded(limit) => {
                let entries = match limit {
                    ParseLimit::Extensions => "X.509 extensions",
                    ParseLimit::CertificatePolicies => "certificate policies",
                    ParseLimit::PolicyMappings => "policy mappings",
                    ParseLimit::Hosts => "host inputs",
                    ParseLimit::Scts => "signed certificate timestamps",
                };
                write!(f, "more {entries} than the {} that are read", limit.max())
            }
            Self::UnsupportedName => {
                f.write_str("a name is of a form, or has a type of value, that is not supported")
            }
        }
    }
}

impl core::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(cause) => Some(cause),
            Self::Rsa(cause) => Some(cause),
            Self::RsaKey(cause) => Some(cause),
            Self::EcdsaSigning(cause) => Some(cause),
            Self::RsaSigning(cause) => Some(cause),
            Self::RsaGeneration(cause) => Some(cause),
            Self::Ec(cause) => Some(cause),
            Self::EcKey(cause) => Some(cause),
            Self::EcSignature(cause) => Some(cause),
            Self::MlDsa(cause) => Some(cause),
            Self::MlDsaKey(cause) => Some(cause),
            Self::MlDsaSigning(cause) => Some(cause),
            Self::Entropy(cause) => Some(cause),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for Error {}

/// The extension a certificate, a CRL or an OCSP response was refused for. This crate cannot
/// process it where it stands, or cannot process something in it. It
/// is always a critical one, but for a CRL: [`CrlError`](super::CrlError) says which others
/// that is refused for. Inspect its identifier explicitly: peer-supplied identifiers are excluded
/// from diagnostic formatting.
///
/// Clones share the identifier, which can be as long as what the peer sent, and a search for
/// a path keeps a refusal for every issuer it tried.
#[derive(Clone, PartialEq, Eq)]
pub struct UnsupportedExtension(Arc<OidBuf>);

impl From<Oid<'_>> for UnsupportedExtension {
    fn from(id: Oid<'_>) -> Self {
        Self(Arc::new(id.into()))
    }
}

impl UnsupportedExtension {
    /// Its object identifier.
    pub fn oid(&self) -> Oid<'_> {
        self.0.as_oid()
    }
}

impl core::fmt::Debug for UnsupportedExtension {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnsupportedExtension")
    }
}

impl From<straumr_crypto::rng::DrawError> for Error {
    fn from(error: straumr_crypto::rng::DrawError) -> Self {
        match error {
            straumr_crypto::rng::DrawError::Source(cause) => Self::Entropy(cause),
            straumr_crypto::rng::DrawError::Exhausted => Self::ScalarExhausted,
        }
    }
}

#[cfg(test)]
mod tests;
