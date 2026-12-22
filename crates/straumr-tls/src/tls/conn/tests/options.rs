use super::*;
use crate::tls::opts::EngineCommon;
use crate::tls::plan::CertificateRequestPlan;
use alloc::sync::Arc;

macro_rules! fixture_options {
    ($($ty:ty),*) => { $(
        impl $ty {
            pub(in crate::tls::conn) fn options(&mut self) -> &mut EngineCommon {
                Arc::make_mut(&mut self.common)
            }
            pub(in crate::tls::conn) fn configure(mut self, change: impl FnOnce(&mut EngineCommon)) -> Self {
                change(self.options());
                self
            }
        }
    )* };
}
fixture_options!(ClientConfig, ClientConfig12, ServerConfig, ServerConfig12);

impl ServerConfig12 {
    /// Has clients authenticate by another policy.
    pub(super) fn judging(mut self, policy: crate::signature_registry::SignaturePolicy) -> Self {
        let common = self.options();
        common.signature_policy = policy;
        self.request = CertificateRequestPlan::new(
            ProtocolVersion::TLSv1_2,
            &self.common.signature_policy,
            &self.common.issuer_policy,
        );
        self
    }
}
