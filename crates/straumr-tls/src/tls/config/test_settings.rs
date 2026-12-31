//! Changes to what a helper of a test has made. The trust in there has its type erased, so
//! these find it again, and panic where a program could not have made the setting.

use super::{ClientConfigBuilder, Common, ServerConfigBuilder};
use crate::tls::trust::ServerAuth;
use crate::tls::{CertificateVerifier, ClientAuth, CrlStore, RootTrust, SoleVerifier, Trust};
use crate::x509::Time;
use alloc::sync::Arc;

impl Common {
    /// Stops the calendar at `time`.
    pub(crate) fn date(&mut self, time: Time) {
        let unix = time.to_unix_checked().unwrap();
        self.clock = straumr_test_support::HandClock::dated(core::time::Duration::from_secs(unix));
    }
}

impl<P> ClientConfigBuilder<Trust, P> {
    pub(crate) fn dated(mut self, time: Time) -> Self {
        self.settings.common.date(time);
        self
    }
    fn roots(mut self, change: impl FnOnce(RootTrust) -> RootTrust) -> Self {
        self.trust.change(change);
        self
    }
    pub(crate) fn crls(self, store: CrlStore) -> Self {
        self.roots(|trust| trust.crls(store))
    }
    /// Beside roots, and as the sole one where nothing was checked.
    pub(crate) fn certificate_verifier(mut self, verifier: Arc<dyn CertificateVerifier>) -> Self {
        if matches!(self.trust.auth(), ServerAuth::Unchecked) {
            self.trust = SoleVerifier::dangerously_trust(verifier).into();
            return self;
        }
        self.roots(|trust| trust.certificate_verifier(verifier))
    }
    pub(crate) fn request_stapled_crl(mut self, request: bool) -> Self {
        if let ServerAuth::Sole(sole) = self.trust.auth() {
            self.trust = sole.clone().request_stapled_crl(request).into();
            return self;
        }
        self.roots(|trust| trust.request_stapled_crl(request))
    }
}

impl ServerConfigBuilder {
    pub(crate) fn dated(mut self, time: Time) -> Self {
        self.settings.common.date(time);
        self
    }
    fn clients(mut self, change: impl FnOnce(ClientAuth) -> ClientAuth) -> Self {
        let auth = self.settings.client_auth.take();
        self.settings.client_auth = Some(change(auth.expect("clients are asked")));
        self
    }
    pub(crate) fn certificate_verifier(self, verifier: Arc<dyn CertificateVerifier>) -> Self {
        self.clients(|auth| auth.certificate_verifier(verifier))
    }
}
