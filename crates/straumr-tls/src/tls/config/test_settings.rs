//! Changes to what a helper of a test has made. The trust in there has its type erased, so
//! these find it again, and panic where a program could not have made the setting.

use super::{
    ClientConfigBuilder, ClientTarget, Common, ConfigError, ServerConfigBuilder, ServerIdentity,
};
use crate::tls::codec::{CipherSuite, GroupCode};
use crate::tls::config::compile::CompiledClient;
use crate::tls::trust::ServerAuth;
use crate::tls::{CertificateVerifier, ClientAuth, CrlStore, RootTrust, SoleVerifier, Trust};
use crate::tls::{ClientPolicy, ServerPolicy};
use crate::tls::{NamedGroup, SupportedCipherSuite};
use crate::x509::Time;
use alloc::sync::Arc;
use alloc::vec::Vec;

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

impl ClientTarget {
    /// The same target with engines that no policy gives.
    pub(crate) fn with_engines(mut self, engines: CompiledClient) -> Self {
        self.config.engines = Arc::new(engines);
        self
    }
}

impl ServerConfigBuilder {
    /// Another policy, to start from what a test's helper made.
    pub(crate) fn policy(mut self, change: impl FnOnce(ServerPolicy) -> ServerPolicy) -> Self {
        self.settings.policy = change(self.settings.policy);
        self
    }
    /// Changes what is stapled.
    pub(crate) fn staple(
        mut self,
        change: impl FnOnce(ServerIdentity) -> Result<ServerIdentity, ConfigError>,
    ) -> Self {
        self.settings.identity = change(self.settings.identity).unwrap();
        self
    }
}

impl<T, P> ClientConfigBuilder<T, P> {
    /// Another policy, to start from what a test's helper made.
    pub(crate) fn policy(mut self, change: impl FnOnce(ClientPolicy) -> ClientPolicy) -> Self {
        self.settings.policy = change(self.settings.policy);
        self
    }
    /// Exactly these suites and groups, in this order.
    pub(crate) fn offering(self, suites: &[CipherSuite], groups: &[GroupCode]) -> Self {
        let suite = |s: &CipherSuite| SupportedCipherSuite::from_codepoint(s.codepoint());
        let suites: Vec<_> = suites.iter().map(|s| suite(s).expect("a suite")).collect();
        self.policy(|p| p.cipher_suites(&suites)).grouped(groups)
    }
    /// Exactly these groups, in this order.
    pub(crate) fn grouped(self, groups: &[GroupCode]) -> Self {
        let group = |g: &GroupCode| NamedGroup::from_wire(*g).expect("a group");
        let groups: Vec<_> = groups.iter().map(group).collect();
        self.policy(|p| p.with_groups(&groups))
    }
}
