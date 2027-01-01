//! X.509 v3 certificates (RFC 5280), built on the [`der`](straumr_crypto::der) and
//! [`rsa`](straumr_crypto::rsa) layers.
//!
//! Supports generating self-signed certificates, issuing (signing)
//! certificates from a CA key, and parsing + signature verification, using
//! RSA, ECDSA and pure ML-DSA.

// Keep DER byte assignments and their inverse together, including reserved gaps.
macro_rules! byte_enum {
    ($(#[$attr:meta])* pub enum $name:ident {
        $($(#[$doc:meta])* $variant:ident = $value:expr,)*
    }
    $(#[$method:meta])* $vis:vis fn $decode:ident) => {
        $(#[$attr])*
        #[repr(u8)]
        pub enum $name {
            $($(#[$doc])* $variant = $value,)*
        }

        impl $name {
            $(#[$method])*
            $vis fn $decode(byte: u8) -> Option<Self> {
                $(if byte == Self::$variant as u8 {
                    return Some(Self::$variant);
                })*
                None
            }
        }
    };
}

// Issuance is part of the base X.509 API. The server's loopback
// identity and the certificate builders share the same key types and
// encoders as verification, with no optional dependency to isolate.
#[doc(hidden)]
pub mod cert;
mod crl;
mod csr;
pub mod extension;
pub mod fault;
pub(crate) mod limits;
pub use limits::ParseBudget;
mod encoded;
pub(crate) mod name;
mod name_constraints;
pub mod ocsp;
pub mod oid;
#[cfg(all(
    feature = "system-trust",
    any(windows, target_os = "macos", test, feature = "test-support")
))]
pub(crate) mod partial;
pub mod sct;
mod serial;
mod sigalg;
mod signed;
pub use encoded::{EncodedName, EncodedSpki, NameRef, SpkiRef};
pub use signed::Unverified;
pub(crate) use signed::{AdmissionFailure, Admitted};
mod issue;
#[cfg(test)]
mod issue_tests;
mod names;
mod signer;
pub use issue::{IssueError, Issuer, Prepared, Profile};
pub use names::{DnsBase, DnsPattern, EmailBase, Mailbox, Uri, UriBase};
pub(crate) mod time;
pub(crate) use time::Window;

/// Strictly decoded fields and subject key borrowing the original bytes.
/// This does not establish trust or verify the issuer signature.
pub use cert::CertificateRef;

impl<'a> CertificateRef<'a> {
    pub fn read(der: &'a [u8]) -> Result<Self, Error> {
        ParseBudget::STANDARD.admit(der.len(), 0)?;
        Certificate::decode_checked(der)
    }
    pub fn public_key(&self) -> &straumr_crypto::keys::AnyPublicKey {
        &self.key
    }
    pub fn is_self_issued(&self) -> bool {
        self.fields.self_issued()
    }
    pub fn issuer_der(&self) -> NameRef<'a> {
        self.fields.issuer_der()
    }
    pub fn subject_der(&self) -> NameRef<'a> {
        self.fields.subject_der()
    }
    pub fn validity(&self) -> &Validity {
        &self.fields.validity
    }
    pub fn serial_number(&self) -> &SerialNumber {
        &self.fields.serial
    }
}

pub use cert::{CaStatus, Certificate, CertificateInspection};
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use crl::CrlFixture;
pub use crl::{
    CertificateRevocationList, Crl, CrlError, CrlInspection, RevocationReason, RevokedCertificate,
};
pub use csr::{AuthorizedRequest, CertificationRequest, RequestReview, VerifiedRequest};
pub use extension::{
    ConstraintSet, DeclaredRole, ExtendedKeyUsage, Extension, GeneralName, KeyIdentifier,
    KeyPurpose, KeyUsage, KeyUsageBit, KeyUsageBits, PolicyOid, Subtree,
};
pub use fault::Fault;
pub use name::{DistinguishedName, Name, NameAttribute, NameValue, ToName};
pub(crate) use name::{EMPTY_NAME, check_directory_string};
pub use name_constraints::{
    DnsSubtree, EmailSubtree, GeneralNameForm, GeneralNameForms, HostSubtree, IpSubtree,
    NameConstraints, NameSubtrees,
};
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use ocsp::ResponseData;
pub use ocsp::{
    OcspCertId, OcspCertStatus, OcspError, OcspErrorStatus, OcspHash, OcspRequest,
    OcspRequestBuilder, OcspResponse, OcspResponseType, OcspSingleResponse, Response,
};
pub use sct::{
    CheckedScts, CtLog, CtLogError, CtTimestamp, ListedSct, LogId, MAX_SCTS, Sct, SctList,
    SctVerification,
};
pub use serial::{CrlNumber, SerialNumber};
pub(crate) use sigalg::KeptAlgorithm;
pub use sigalg::SignatureAlgorithmIdentifier;
pub use signer::CertSigner;
pub use straumr_crypto::signature::SignatureAlgorithm;
pub use time::{Time, Validity, ValidityError};

use alloc::sync::Arc;
use straumr_crypto::der::{Oid, OidBuf};

/// Errors from X.509 encoding, parsing, and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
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
    RsaSigning(straumr_crypto::rsa::SignError),
    RsaGeneration(straumr_crypto::rsa::GenerationError),
    MlDsaSigning(straumr_crypto::mldsa::SignError),
    /// Key generation, nonce generation or signing failed to obtain randomness
    /// or exhausted its retries.
    Entropy(straumr_crypto::rng::RngError),
    /// An algorithm or a kind of key that this crate does not support.
    UnsupportedAlgorithm,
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
    /// The document exceeds the selected byte or record allowance.
    DocumentLimit {
        bytes: usize,
        records: usize,
    },
    /// The first excess extension, by enclosing field and zero-based index.
    ExtensionLimit(fault::ExtensionsField, usize),
    /// There is a name that this crate does not read: one with an attribute whose
    /// value is of another type than it knows, or an `otherName`, `x400Address`,
    /// `ediPartyName` or `registeredID` in a list of names that is to be returned
    /// whole, as [`CertificationRequest::requested_alt_names`] does. That says nothing
    /// about whether the rest is sound either.
    UnsupportedName,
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
            PublicKeyError::PssAlgorithm | PublicKeyError::UnsupportedAlgorithm => {
                Error::UnsupportedAlgorithm
            }
            PublicKeyError::PssParameters(rule) => fault::PssField::PublicKey.breaks(rule),
            PublicKeyError::X25519Length => Error::Malformed(Fault::X25519KeyLength),
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Der(_) => f.write_str("the X.509 structure cannot be read"),
            Error::Entropy(_) => {
                f.write_str("randomness or retries exhausted for the X.509 operation")
            }
            Error::Ec(_) | Error::EcKey(_) | Error::EcSignature(_) => {
                f.write_str("an elliptic curve key or signature cannot be used")
            }
            Error::Rsa(_) | Error::RsaKey(_) | Error::RsaSigning(_) | Error::RsaGeneration(_) => {
                f.write_str("an RSA key or signature cannot be used")
            }
            Error::MlDsa(_) | Error::MlDsaKey(_) | Error::MlDsaSigning(_) => {
                f.write_str("an ML-DSA key or signature cannot be used")
            }
            Error::UnsupportedAlgorithm => {
                f.write_str("the algorithm or the kind of key is not supported")
            }
            Error::DisallowedAlgorithm => {
                f.write_str("the signature policy does not permit the signature algorithm")
            }
            Error::KeyMismatch => f.write_str("signature algorithm does not fit the key"),
            Error::DisallowedKey => f.write_str("the signature policy does not permit the key"),
            Error::Malformed(fault) => core::fmt::Display::fmt(fault, f),
            Error::DocumentLimit { bytes, records } => write!(
                f,
                "document exceeds budget of {bytes} DER bytes or {records} records"
            ),
            Error::ExtensionLimit(field, index) => write!(
                f,
                "extension {index} in {field:?} exceeds the limit of {}",
                ParseLimit::Extensions.max()
            ),
            Error::LimitExceeded(limit) => {
                let entries = match limit {
                    ParseLimit::Extensions => "X.509 extensions",
                    ParseLimit::CertificatePolicies => "certificate policies",
                    ParseLimit::PolicyMappings => "policy mappings",
                    ParseLimit::Hosts => "host inputs",
                    ParseLimit::Scts => "signed certificate timestamps",
                };
                write!(f, "more {entries} than the {} that are read", limit.max())
            }
            Error::UnsupportedName => {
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

mod identity;
#[cfg(test)]
mod mldsa_tests;
#[cfg(test)]
mod structure_tests;

/// The extension a certificate, a CRL or an OCSP response was refused for. This crate cannot
/// process it where it stands, or cannot process something in it. It
/// is always a critical one, but for a CRL: [`CrlError`] says which others that is refused
/// for. Inspect its identifier explicitly: peer-supplied identifiers are excluded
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

#[cfg(test)]
mod error_tests {
    use super::Error;
    use straumr_crypto::rng::{CryptoRng, RngCore, RngError};

    #[test]
    fn an_rsa_key_without_randomness_is_an_entropy_failure() {
        struct Unavailable;
        impl CryptoRng for Unavailable {}
        impl RngCore for Unavailable {
            fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), RngError> {
                Err(RngError::Entropy(
                    straumr_base::entropy::EntropyError::Unavailable,
                ))
            }
        }
        let make = || -> Result<_, Error> {
            Ok(straumr_crypto::rsa::RsaPrivateKey::try_generate(
                2048,
                &mut Unavailable,
            )?)
        };
        assert_eq!(
            make().err(),
            Some(Error::Entropy(RngError::Entropy(
                straumr_base::entropy::EntropyError::Unavailable
            )))
        );
        let short = straumr_crypto::rsa::SignError::PssCapacity {
            available: 64,
            digest: 32,
            salt: 32,
        };
        assert_eq!(Error::from(short), Error::RsaSigning(short));
    }

    #[test]
    fn a_key_is_refused_by_the_rule_that_it_breaks() {
        use super::Fault;
        use super::fault::PssField;
        use alloc::string::ToString;
        use straumr_crypto::keys::{PssRule, PublicKeyError};
        for (error, fault) in [
            (
                PublicKeyError::PssParameters(PssRule::SaltLengthTooWide),
                Fault::PssParameters(PssField::PublicKey, PssRule::SaltLengthTooWide),
            ),
            (PublicKeyError::X25519Length, Fault::X25519KeyLength),
        ] {
            assert_eq!(Error::from(error), Error::Malformed(fault));
            assert_eq!(error.to_string(), fault.to_string());
        }
    }

    #[test]
    fn a_refused_mldsa_key_is_not_called_a_signature() {
        use super::cert::build_tbs_raw;
        use super::{Certificate, DistinguishedName, Time, Validity};
        use alloc::string::ToString;
        use straumr_crypto::der::{algorithm_identifier, encode_bit_string, encode_sequence};
        use straumr_crypto::{algorithm_oid, mldsa};
        let set = mldsa::ParameterSet::MlDsa65;
        let name = DistinguishedName::common_name("short key").to_der();
        let algorithm = algorithm_identifier(
            algorithm_oid::SHA256_WITH_RSA,
            straumr_crypto::der::Parameters::Null,
        );
        let with_key_of = |length| {
            let key = encode_bit_string(&alloc::vec![7; length]);
            let spki = encode_sequence(
                &[
                    algorithm_identifier(set.oid(), straumr_crypto::der::Parameters::Absent),
                    key,
                ]
                .concat(),
            );
            let validity = Validity::new(Time::from_unix(1), Time::from_unix(2)).unwrap();
            let tbs = build_tbs_raw(1, &name, &name, &validity, &spki, &algorithm, &[]).unwrap();
            let signature = encode_bit_string(&[1]);
            let der = encode_sequence(&[tbs, algorithm.clone(), signature].concat());
            crate::x509::CertificateInspection::from_der(der).unwrap()
        };
        let whole = with_key_of(set.public_key_len());
        whole.subject_public_key().unwrap();
        Certificate::decode_checked(whole.to_der()).unwrap();

        let short = with_key_of(set.public_key_len() - 1);
        assert_eq!(short.check_well_formed(), Ok(()));
        for error in [
            short.subject_public_key().err().unwrap(),
            Certificate::decode_checked(short.to_der()).err().unwrap(),
        ] {
            assert_eq!(
                error,
                Error::MlDsaKey(mldsa::Error::InvalidKey {
                    set,
                    form: mldsa::KeyForm::Public,
                    fault: mldsa::ImportFault::Length
                })
            );
            assert_eq!(
                error.to_string(),
                "an ML-DSA key or signature cannot be used"
            );
            let source = core::error::Error::source(&error).unwrap();
            assert_eq!(
                source.downcast_ref(),
                Some(&mldsa::Error::InvalidKey {
                    set,
                    form: mldsa::KeyForm::Public,
                    fault: mldsa::ImportFault::Length
                })
            );
        }
    }
}

#[cfg(test)]
mod profile_tests {
    use super::oid;
    use crate::pki::profile::CaRole::*;

    #[test]
    fn critical_certificate_extensions_by_role() {
        let profiles = [Anchor, Intermediate, Leaf, OcspResponder];
        for (id, expected) in [
            (oid::BASIC_CONSTRAINTS, [true; 4]),
            (oid::KEY_USAGE, [true; 4]),
            (oid::EXT_KEY_USAGE, [true; 4]),
            (oid::SUBJECT_ALT_NAME, [true; 4]),
            (oid::NAME_CONSTRAINTS, [true, true, true, false]),
            (oid::CERTIFICATE_POLICIES, [false, true, true, false]),
            (oid::POLICY_MAPPINGS, [false, true, true, false]),
            (oid::POLICY_CONSTRAINTS, [true, true, true, false]),
            (oid::INHIBIT_ANY_POLICY, [true, true, true, false]),
            (oid::ID_PKIX_OCSP_NOCHECK, [false, false, false, true]),
            (oid::ID_PKIX_OCSP_NONCE, [false; 4]),
            (oid::SUBJECT_KEY_IDENTIFIER, [false; 4]),
            (oid::AUTHORITY_KEY_IDENTIFIER, [false; 4]),
            (oid::CRL_DISTRIBUTION_POINTS, [false; 4]),
            (oid::SCT_LIST, [false; 4]),
            (oid::CT_POISON, [false; 4]),
        ] {
            assert_eq!(
                profiles.map(|profile| profile.permits_extension(super::cert::Kind::of(id))),
                expected,
                "{id:?}"
            );
        }
    }
}
