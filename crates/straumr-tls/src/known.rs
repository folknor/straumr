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
        tls::ReferenceNameError,
        tls::NotSigningKey,
        tls::ManualSigner,
        tls::LocalKeyRequired,
        tls::IdentityError,
        tls::EmptyRoots,
        crate::model::TlsWorkerFailure,
        crate::signature_registry::UnknownAlgorithm,
        tls::KeyLogRefusal,
        tls::PemCrlsError,
        tls::CrlRefreshError,
        tls::CertificateError,
        tls::PeerCheckError,
        tls::CertificateReason,
        tls::OcspRefusal,
        tls::SignerFailure,
        tls::StoreError,
        tls::VerifierError,
        tls::VerifierUnavailable,
        x509::Error,
        x509::IssueError,
        x509::Unverified,
        x509::CrlError,
        x509::CtLogError,
        x509::OcspError,
        tls::OcspCheckError,
        crate::InvalidFingerprint,
        #[cfg(any(feature = "tokio", feature = "futures-io"))]
        crate::VerifierLimit,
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
    .or_else(|| straumr_time::known(error))
}

#[test]
fn configuration_and_verification_errors_keep_their_reasons() {
    use crate::{signature_registry::UnknownAlgorithm, tls, x509};
    use alloc::string::ToString as _;
    use straumr_base::{OperatorError, Shown};

    let name = tls::ReferenceNameError::InvalidDns;
    let config = tls::ConfigError::InvalidServerName(name);
    let line = OperatorError::new(&config, known).to_string();
    assert!(line.ends_with(": InvalidDns"), "{line}");

    let errors: [&dyn Error; 12] = [
        &tls::NotSigningKey,
        &tls::ManualSigner,
        &tls::LocalKeyRequired,
        &tls::IdentityError::KeyMismatch,
        &tls::EmptyRoots,
        &crate::model::TlsWorkerFailure::Lost,
        &UnknownAlgorithm,
        &tls::KeyLogRefusal::Owner,
        &tls::PemCrlsError { skipped: vec![] },
        &tls::CrlRefreshError::Count {
            index: crate::tls::CrlInputIndex(3),
        },
        &x509::Unverified::Unchecked(x509::Error::UnsupportedAlgorithm),
        &x509::IssueError::Invalid(x509::Error::KeyMismatch),
    ];
    for error in errors {
        assert_eq!(
            format!("{:?}", Shown::new(error, known)),
            format!("{error:?}")
        );
    }
}
