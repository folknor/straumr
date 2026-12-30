//! Fixed verification times inside the fixture certificate validity window.
use super::{ClientConfig, ClientConfig12};
use crate::tls::RootCertStore;
use crate::x509::Time;

/// A verification time inside the test certificates' validity.
pub(super) fn fixture_time() -> Time {
    Time::utc(2026, 5, 1, 0, 0, 0)
}

/// [`ClientConfig::trusting`] with `verification_time` pinned to
/// [`fixture_time`].
pub(super) fn client_config(roots: RootCertStore) -> ClientConfig {
    let mut config = ClientConfig::trusting(roots);
    config.options().verification_time = Some(fixture_time());
    config
}

/// [`ClientConfig12::trusting`] with `verification_time` pinned to
/// [`fixture_time`].
pub(super) fn client_config12(roots: RootCertStore) -> ClientConfig12 {
    ClientConfig12::trusting(roots).configure(|opts| opts.verification_time = Some(fixture_time()))
}

/// Remembers the staple a verifier was shown.
#[derive(Default)]
pub(super) struct SeenStaple(pub std::sync::Mutex<Option<Option<alloc::vec::Vec<u8>>>>);
impl crate::tls::CertificateVerifier for SeenStaple {
    #[expect(
        clippy::unwrap_in_result,
        reason = "A poisoned fixture lock must fail the test independently of certificate verification"
    )]
    fn verify(
        &self,
        peer: &crate::tls::PeerCertificates<'_>,
    ) -> Result<(), crate::tls::VerifierError> {
        *self.0.lock().unwrap() = Some(
            peer.ocsp_response(straumr_diagnostics::OcspIndex(0))
                .map(<[u8]>::to_vec),
        );
        Ok(())
    }
}
