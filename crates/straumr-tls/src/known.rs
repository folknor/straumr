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
    use crate::tls;
    if let Some(known) = crate::stream::known(error) {
        return Some(known);
    }
    straumr_base::plain!(error;
        tls::Error,
        tls::ConfigError,
        tls::NotSigningKey,
        tls::ManualSigner,
        tls::LocalKeyRequired,
        tls::IdentityError,
        tls::EmptyRoots,
        crate::model::TlsWorkerFailure,
        tls::KeyLogRefusal,
        tls::CertificateError,
        tls::PeerCheckError,
        tls::SignerFailure,
        tls::VerifierError,
        tls::VerifierUnavailable,
        #[cfg(any(feature = "tokio", feature = "futures-io"))]
        crate::VerifierLimit,
    )
    .or_else(|| straumr_pki::known(error))
    .or_else(|| straumr_host::known(error))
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
        &tls::CrlStore::new().add_all_pem("").err().unwrap(),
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
