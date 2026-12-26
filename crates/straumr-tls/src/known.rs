use core::error::Error;
use straumr_base::Known;

/// The errors of this crate and of those below it, for the [`Shown`](straumr_base::Shown) of
/// those above it.
///
/// Of what a peer sent they show numbers and no text, also not the identifier of an extension
/// that is not supported. What a verifier or a signer of the caller's gave as its cause is shown
/// by the same rule.
#[doc(hidden)]
pub fn known<'a>(error: &'a (dyn Error + 'static)) -> Option<Known<'a>> {
    use crate::{tls, x509};
    if let Some(known) = crate::stream::known(error) {
        return Some(known);
    }
    straumr_base::plain!(error;
        tls::Error,
        tls::ConfigError,
        tls::CertificateError,
        tls::CertificateReason,
        tls::OcspRefusal,
        tls::SignerFailure,
        tls::StoreError,
        tls::VerifierError,
        tls::VerifierUnavailable,
        x509::Error,
        x509::CrlError,
        x509::CtLogError,
        x509::OcspError,
        x509::ocsp::OcspCheckError,
        crate::InvalidFingerprint,
        #[cfg(any(feature = "tokio", feature = "futures-io"))]
        crate::VerifierLimit,
        #[cfg(any(feature = "native-roots", feature = "system-trust"))]
        crate::RootsError,
        #[cfg(any(feature = "native-roots", feature = "system-trust"))]
        crate::SkipReason,
        #[cfg(feature = "system-trust")]
        crate::ExtraRootError,
        #[cfg(feature = "system-trust")]
        crate::PlatformError,
    )
    .or_else(|| straumr_crypto::known(error))
    .or_else(|| straumr_time::known(error))
}
