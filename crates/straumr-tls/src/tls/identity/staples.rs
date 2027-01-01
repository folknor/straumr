//! Whether what a server staples fits the message that it travels in.

/// A single staple that cannot be installed on a server identity.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StapleError {
    /// The CRL was refused by the certificate reader.
    Crl(straumr_pki::StapledCrlError),
    /// The OCSP response was malformed or unsuccessful.
    Ocsp(crate::x509::OcspError),
    /// The framed response exceeds the TLS 1.2 CertificateStatus limit.
    StatusTooLarge { size: usize, maximum: usize },
    /// The framed CRL exceeds the TLS 1.3 leaf extension limit.
    ExtensionsTooLarge { size: usize, maximum: usize },
}
impl core::fmt::Display for StapleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Crl(_) => f.write_str("stapled CRL cannot be used"),
            Self::Ocsp(_) => f.write_str("stapled OCSP response cannot be used"),
            Self::StatusTooLarge { size, maximum } => write!(
                f,
                "TLS 1.2 CertificateStatus has {size} bytes, maximum {maximum}"
            ),
            Self::ExtensionsTooLarge { size, maximum } => write!(
                f,
                "TLS 1.3 leaf extensions have {size} bytes, maximum {maximum}"
            ),
        }
    }
}
impl core::error::Error for StapleError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Crl(straumr_pki::StapledCrlError::Invalid(e)) => Some(e),
            Self::Crl(e) => Some(e),
            Self::Ocsp(e) => Some(e),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for StapleError {}

pub(crate) struct Oversize {
    pub size: usize,
    pub maximum: usize,
}

use crate::tls::codec::extension::{certificate_status_len, leaf_staples_len};

/// In the extensions of the leaf, whose length has 16 bits (RFC 8446 section 4.4.2).
pub(crate) fn check_staples(ocsp: Option<&[u8]>, crl: Option<&[u8]>) -> Result<(), Oversize> {
    let size = leaf_staples_len(ocsp, crl);
    let maximum = usize::from(u16::MAX);
    if size > maximum {
        return Err(Oversize { size, maximum });
    }
    Ok(())
}

/// The same for TLS 1.2, which has a message for an OCSP response, and 24 bits for the length of
/// that.
pub(crate) fn check_status(ocsp: &[u8]) -> Result<(), StapleError> {
    let size = certificate_status_len(ocsp);
    let maximum = (1 << 24) - 1;
    if size > maximum {
        return Err(StapleError::StatusTooLarge { size, maximum });
    }
    Ok(())
}
