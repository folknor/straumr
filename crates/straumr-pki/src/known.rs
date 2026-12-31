use core::error::Error;
use straumr_base::Known;
#[doc(hidden)]
pub fn known<'a>(error: &'a (dyn Error + 'static)) -> Option<Known<'a>> {
    use crate::x509;
    straumr_base::plain!(error;
        crate::ConfigError,
        crate::ReferenceNameError,
        crate::signature_registry::UnknownAlgorithm,
        crate::PemCrlsError,
        crate::CrlRefreshError,
        crate::CertificateError,
        crate::CertificateReason,
        crate::OcspRefusal,
        crate::StoreError,
        x509::Error,
        x509::IssueError,
        x509::Unverified,
        x509::CrlError,
        x509::CtLogError,
        x509::OcspError,
        crate::OcspCheckError,
        crate::InvalidFingerprint,
        crate::PemRootsError,
        crate::RootsError,
        #[cfg(any(feature = "native-roots", feature = "system-trust"))]
        crate::SkipReason,
        #[cfg(feature = "system-trust")]
        crate::ExtraRootError,
        #[cfg(feature = "system-trust")]
        crate::SystemTrustError,
        #[cfg(feature = "system-trust")]
        crate::PlatformError,
    )
    .or_else(|| straumr_crypto::known(error))
}
