use super::*;
use crate::tls::opts::{ClientCommon, ServerCommon};
use crate::tls::plan::CertificateRequestPlan;
use alloc::sync::Arc;

macro_rules! fixture_options {
    ($($ty:ty, $common:ty;)*) => { $(
        impl $ty {
            pub(in crate::tls::conn) fn options(&mut self) -> &mut $common {
                Arc::make_mut(&mut self.common)
            }
            pub(in crate::tls::conn) fn configure(mut self, change: impl FnOnce(&mut $common)) -> Self {
                change(self.options());
                self
            }
        }
    )* };
}
fixture_options!(
    ClientConfig, ClientCommon;
    ClientConfig12, ClientCommon;
    ServerConfig, ServerCommon;
    ServerConfig12, ServerCommon;
);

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
