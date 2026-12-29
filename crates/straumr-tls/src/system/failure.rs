//! Native failures and their operation.
/// A platform call or local processing step in certificate verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformOperation {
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
    /// A length as a DWORD.
    Length,
    /// Reading the CERT_CHAIN_CONTEXT.
    ReadChain,
    /// Reading the path the system chose.
    ReadPath,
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
    /// The server name as a wide string.
    ServerName,
    /// The verification time, which has to be between 1970 and the end of 9999.
    VerificationTime,
}

impl core::fmt::Display for PlatformOperation {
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
            Self::Length => "a length as a DWORD",
            Self::ReadChain => "reading the CERT_CHAIN_CONTEXT",
            Self::ReadPath => "reading the path the system chose",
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
            Self::ServerName => "the server name as a wide string",
            Self::VerificationTime => "the verification time",
        })
    }
}

/// Native code together with its source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformCode {
    Windows(u32),
    MacStatus(i32),
    MacEvaluation(isize),
    OtherDomain(isize),
}

/// The machine's own certificate verification could not be asked: a call to
/// Windows or macOS failed, or could not be made. It is the cause of a
/// [`VerifierUnavailable`](crate::tls::VerifierUnavailable) and says nothing
/// about the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlatformError {
    operation: PlatformOperation,
    code: Option<PlatformCode>,
}

impl PlatformError {
    #[cfg(any(windows, target_os = "macos", test))]
    pub(super) fn failed(
        operation: PlatformOperation,
        code: Option<PlatformCode>,
    ) -> crate::tls::VerifierError {
        crate::tls::VerifierError::unavailable(Self { operation, code })
    }

    /// The system function that failed, or what could not be handed to it.
    pub fn operation(&self) -> PlatformOperation {
        self.operation
    }

    /// The system's own code: an `OSStatus` of macOS, a `GetLastError` of
    /// Windows. `None` where it gives none.
    pub fn code(&self) -> Option<PlatformCode> {
        self.code
    }
}

impl core::fmt::Display for PlatformError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.operation {
            PlatformOperation::VerificationTime => {
                f.write_str("the verification time is not between 1970 and the end of 9999")?;
            }
            PlatformOperation::ServerName => {
                f.write_str("the server name cannot be handed to the system")?;
            }
            PlatformOperation::Length => {
                f.write_str("the input is too long for the system")?;
            }
            op => write!(f, "could not verify the certificate chain at {op}")?,
        }
        self.code.map_or(Ok(()), |code| write!(f, " ({code:?})"))
    }
}

impl core::error::Error for PlatformError where Self: Send + Sync + 'static {}
