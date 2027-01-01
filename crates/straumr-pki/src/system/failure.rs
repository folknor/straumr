//! Native failures and their operation.
/// A platform call in certificate verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformCall {
    /// CFArrayCreate.
    CFArrayCreate,
    /// CFDataCreate.
    CFDataCreate,
    /// CFDateCreate.
    CFDateCreate,
    /// CFStringCreateWithBytes.
    CFStringCreateWithBytes,
    /// CertAddEncodedCertificateToStore.
    CertAddEncodedCertificateToStore,
    /// CertAddEncodedCertificateToStore for an extra root.
    CertAddEncodedCertificateToStoreExtraRoot,
    /// CertGetCertificateChain.
    CertGetCertificateChain,
    /// CertOpenStore.
    CertOpenStore,
    /// CertSetCertificateContextProperty.
    CertSetCertificateContextProperty,
    /// CertVerifyCertificateChainPolicy.
    CertVerifyCertificateChainPolicy,
    /// SecCertificateCopyData.
    SecCertificateCopyData,
    /// SecCertificateCreateWithData for an extra root.
    SecCertificateCreateWithDataExtraRoot,
    /// SecPolicyCreateSSL.
    SecPolicyCreateSSL,
    /// SecTrustCreateWithCertificates.
    SecTrustCreateWithCertificates,
    /// SecTrustEvaluateWithError.
    SecTrustEvaluateWithError,
    /// SecTrustGetCertificateAtIndex.
    SecTrustGetCertificateAtIndex,
    /// SecTrustGetCertificateCount.
    SecTrustGetCertificateCount,
    /// SecTrustSetAnchorCertificates.
    SecTrustSetAnchorCertificates,
    /// SecTrustSetAnchorCertificatesOnly.
    SecTrustSetAnchorCertificatesOnly,
    /// SecTrustSetOCSPResponse.
    SecTrustSetOCSPResponse,
    /// SecTrustSetVerifyDate.
    SecTrustSetVerifyDate,
}

impl core::fmt::Display for PlatformCall {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::CFArrayCreate => "CFArrayCreate",
            Self::CFDataCreate => "CFDataCreate",
            Self::CFDateCreate => "CFDateCreate",
            Self::CFStringCreateWithBytes => "CFStringCreateWithBytes",
            Self::CertAddEncodedCertificateToStore => "CertAddEncodedCertificateToStore",
            Self::CertAddEncodedCertificateToStoreExtraRoot => {
                "CertAddEncodedCertificateToStore for an extra root"
            }
            Self::CertGetCertificateChain => "CertGetCertificateChain",
            Self::CertOpenStore => "CertOpenStore",
            Self::CertSetCertificateContextProperty => "CertSetCertificateContextProperty",
            Self::CertVerifyCertificateChainPolicy => "CertVerifyCertificateChainPolicy",
            Self::SecCertificateCopyData => "SecCertificateCopyData",
            Self::SecCertificateCreateWithDataExtraRoot => {
                "SecCertificateCreateWithData for an extra root"
            }
            Self::SecPolicyCreateSSL => "SecPolicyCreateSSL",
            Self::SecTrustCreateWithCertificates => "SecTrustCreateWithCertificates",
            Self::SecTrustEvaluateWithError => "SecTrustEvaluateWithError",
            Self::SecTrustGetCertificateAtIndex => "SecTrustGetCertificateAtIndex",
            Self::SecTrustGetCertificateCount => "SecTrustGetCertificateCount",
            Self::SecTrustSetAnchorCertificates => "SecTrustSetAnchorCertificates",
            Self::SecTrustSetAnchorCertificatesOnly => "SecTrustSetAnchorCertificatesOnly",
            Self::SecTrustSetOCSPResponse => "SecTrustSetOCSPResponse",
            Self::SecTrustSetVerifyDate => "SecTrustSetVerifyDate",
        })
    }
}

use crate::PlatformCode;
/// The machine's own certificate verification could not be asked: a call to
/// Windows or macOS failed, or could not be made. straumr-tls gives it as the cause of its
/// `Error::VerifierUnavailable`. It says nothing about the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformError {
    Call {
        call: PlatformCall,
        code: Option<PlatformCode>,
    },
    Input(PlatformInput),
    Answer(PlatformAnswer),
}
/// An input that the machine cannot represent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformInput {
    Length,
    ServerName,
    VerificationTime,
}
/// An unreadable part of the answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformAnswer {
    Chain,
    Path,
}

#[cfg(any(windows, target_os = "macos", test))]
impl PlatformError {
    pub(super) fn failed(
        call: PlatformCall,
        code: Option<PlatformCode>,
    ) -> crate::system::VerifierError {
        Self::Call { call, code }.into()
    }
}
impl From<PlatformError> for crate::system::VerifierError {
    fn from(error: PlatformError) -> Self {
        Self::Unavailable(error)
    }
}
impl core::fmt::Display for PlatformError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Input(PlatformInput::VerificationTime) => {
                f.write_str("the verification time is not between 1970 and the end of 9999")
            }
            Self::Input(PlatformInput::ServerName) => {
                f.write_str("the server name cannot be handed to the system")
            }
            Self::Input(PlatformInput::Length) => {
                f.write_str("the input is too long for the system")
            }
            Self::Answer(PlatformAnswer::Chain) => {
                f.write_str("cannot read the Windows certificate chain")
            }
            Self::Answer(PlatformAnswer::Path) => {
                f.write_str("cannot read the path the system chose")
            }
            Self::Call { call, code } => {
                write!(f, "could not verify the certificate chain at {call}")?;
                code.map_or(Ok(()), |code| write!(f, " ({code:?})"))
            }
        }
    }
}
impl core::error::Error for PlatformError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for PlatformError {}
