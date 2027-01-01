//! What every certificate is held to before anybody relies on it: all of it can be read, its key
//! included, and the key may have the usage that the certificate declares.
//!
//! Who may rely on it for what is not said here. That takes a role, a path and a policy, and
//! `pki::verify` judges a certificate of the peer with them.
use super::frame::CertFields;
use super::{Certificate, CertificateInspection};
use crate::x509::extension::{KeyUsage, KeyUsageBit, usage_rules};
use crate::x509::{
    Error, Fault, NameRef, ParseBudget, SerialNumber, Time, Validity, ValidityError,
};
use straumr_crypto::keys::AnyPublicKey;

/// Strictly decoded fields and subject key borrowing the original bytes.
/// This does not establish trust or verify the issuer signature.
#[derive(Debug)]
pub struct CertificateRef<'a> {
    pub(crate) key: AnyPublicKey,
    pub(crate) fields: CertFields<'a>,
    _checked: (),
}

/// Why a certificate was not read strictly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmissionError {
    Fields(Error),
    Key(Error),
    Forbidden(KeyUsageBit),
    Serial,
}

impl AdmissionError {
    /// An identity may carry an issuer whose algorithm we do not know.
    /// An actual violation is final. If decoding failed earlier, still
    /// enforce the rules on every field we can read.
    pub(crate) fn check_identity(self, cert: &CertificateInspection) -> Result<(), Error> {
        match self {
            Self::Forbidden(_) | Self::Serial => Err(self.x509()),
            Self::Fields(_) | Self::Key(_) => {
                check_positive(&cert.serial_number()?).map_err(Self::x509)?;
                if let Ok(key) = cert.subject_public_key()
                    && !usage_rules(&key).is_empty()
                {
                    check_usage(cert.key_usage()?, &key).map_err(Self::x509)?;
                }
                Ok(())
            }
        }
    }

    pub(crate) fn x509(self) -> Error {
        match self {
            Self::Fields(error) | Self::Key(error) => error,
            Self::Forbidden(_) => Error::Malformed(Fault::MlDsaKeyUsage),
            Self::Serial => Error::Malformed(Fault::SerialZero),
        }
    }
}

/// RFC 5280 §4.1.2.2. Locally installed roots can predate this rule.
pub(super) fn check_positive(serial: &SerialNumber) -> Result<(), AdmissionError> {
    if !serial.is_positive() {
        return Err(AdmissionError::Serial);
    }
    Ok(())
}

pub(super) fn check_usage(usage: KeyUsage, key: &AnyPublicKey) -> Result<(), AdmissionError> {
    match usage.forbidden_for(key) {
        Some(bit) => Err(AdmissionError::Forbidden(bit)),
        None => Ok(()),
    }
}

impl<'a> CertificateRef<'a> {
    /// A certificate whose fields and key can all be read, and whose key may have the usage that it
    /// declares. Whether somebody may rely on it depends on a role, a path or a handshake, and is
    /// judged with that evidence.
    pub(crate) fn with_any_serial(der: &'a [u8]) -> Result<Self, AdmissionError> {
        let fields = ParseBudget::STANDARD.der(der.len());
        let fields = fields.and_then(|()| Certificate::decode_fields(der));
        Self::with_key(fields.map_err(AdmissionError::Fields)?)
    }

    /// The same, and its serial number is not zero. All but a locally installed root have to be
    /// like that.
    pub(crate) fn with_positive_serial(der: &'a [u8]) -> Result<Self, AdmissionError> {
        let cert = Self::with_any_serial(der)?;
        check_positive(&cert.fields.serial)?;
        Ok(cert)
    }

    pub(super) fn with_key(fields: CertFields<'a>) -> Result<Self, AdmissionError> {
        let key = fields.subject_key().map_err(AdmissionError::Key)?;
        check_usage(fields.usage, &key)?;
        Ok(Self {
            key,
            fields,
            _checked: (),
        })
    }

    pub(crate) fn valid_at(&self, now: &Time) -> Result<(), ValidityError> {
        self.fields.validity.check(now)
    }
}

impl Certificate {
    pub(crate) fn decode_checked(der: &[u8]) -> Result<CertificateRef<'_>, Error> {
        CertificateRef::with_any_serial(der).map_err(AdmissionError::x509)
    }
}

impl<'a> CertificateRef<'a> {
    pub fn read(der: &'a [u8]) -> Result<Self, Error> {
        Certificate::decode_checked(der)
    }
    pub fn public_key(&self) -> &AnyPublicKey {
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
