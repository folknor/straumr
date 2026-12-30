//! Compile checked requests into immutable engine settings.
use super::super::config::{ClientSettings, ServerSettings, Versions};
use super::super::conn;
use super::super::identity::Broker;

use super::super::opts::{ClientCommon, EngineCommon, EngineIdentity, ServerCommon};
use super::super::plan::ServerPlan;
use super::super::policy::{Offer, Resolved};
use super::super::trust::{Trust, VerificationPlan};
use super::{AlpnList, ConfigError};
use alloc::sync::Arc;

/// What every connection of a [`ClientConfig`](super::super::ClientConfig) is made from.
#[derive(Clone)]
pub(crate) struct CompiledClient {
    pub(crate) common: Arc<ClientCommon>,
    pub(crate) plan: Arc<Offer>,
    #[cfg(test)]
    pub(crate) test_wire_record_limit: Option<u16>,
    #[cfg(test)]
    pub(crate) test_signature_algorithms:
        Option<alloc::vec::Vec<super::super::codec::SignatureScheme>>,
}

impl CompiledClient {
    pub(crate) fn broker(&self) -> Broker {
        self.common
            .identity
            .as_ref()
            .map_or(Broker::Inline, |id| Broker::for_key(id.key()))
    }
    pub(crate) fn compile(settings: &ClientSettings, trust: &Trust) -> Result<Self, ConfigError> {
        let (resolved, alpn_protocols) = settings.resolve(Some(trust))?;
        let Resolved {
            plan,
            signing,
            rules,
        } = resolved;
        // Exhaustive, so that no setting is forgotten.
        let ClientSettings {
            policy: _,
            common,
            alpn_protocols: _,
            identity,
            request_stapled_crl,
            certificate_message,
        } = settings;
        let verification =
            VerificationPlan::compile(trust.auth(), common.certificate_verifier.clone());
        let identity = identity.as_ref();
        let own = identity.map(|id| Arc::new(EngineIdentity::new(id, signing)));
        Ok(Self {
            common: Arc::new(ClientCommon {
                core: EngineCommon::new(common, rules),
                alpn_protocols,
                verification,
                request_stapled_crl: *request_stapled_crl,
                certificate_message: *certificate_message,
                identity: own,
            }),
            plan: Arc::new(plan),
            #[cfg(test)]
            test_wire_record_limit: None,
            #[cfg(test)]
            test_signature_algorithms: None,
        })
    }
}

/// The engines of the versions that a server serves.
pub(crate) enum ServerEngine {
    Tls12(Arc<conn::ServerConfig12>),
    Tls13(Arc<conn::ServerConfig>),
    /// The hello of the client decides.
    Both {
        tls13: Arc<conn::ServerConfig>,
        tls12: Arc<conn::ServerConfig12>,
    },
}

/// What every connection of a [`ServerConfig`](super::super::ServerConfig) is made from.
pub(crate) struct ServerEngines {
    pub(crate) plan: ServerPlan,
    pub(crate) common: Arc<ServerCommon>,
    pub(crate) engine: ServerEngine,
    pub(crate) broker: Broker,
}

impl ServerEngines {
    pub(crate) fn compile(
        settings: &ServerSettings,
        protocols: alloc::vec::Vec<alloc::vec::Vec<u8>>,
    ) -> Result<(Self, AlpnList), ConfigError> {
        let (resolved, alpn) = settings.resolve(protocols)?;
        let Resolved {
            plan,
            signing,
            rules,
        } = resolved;
        // Exhaustive, so that no setting is forgotten.
        let ServerSettings {
            policy,
            common,
            identity,
            client_auth,
            #[cfg(test)]
            chain_ocsp_responses,
            #[cfg(test)]
                unchecked_staples: _,
        } = settings;
        let own = Arc::new(EngineIdentity::new(identity.identity(), signing));
        let verifier = common.certificate_verifier.clone();
        let shared = Arc::new(ServerCommon {
            core: EngineCommon::new(common, rules),
            peer_verifier: verifier,
            client_auth: client_auth.clone(),
            stapled_ocsp_response: identity.ocsp_response.clone(),
            prefer_client_order: policy.follows_client_order(),
        });
        let tls13 = || {
            Arc::new(conn::ServerConfig::new(
                Arc::clone(&shared),
                Arc::clone(&own),
                &plan,
                identity.crl.clone(),
                #[cfg(test)]
                chain_ocsp_responses.clone(),
            ))
        };
        let tls12 = || {
            Arc::new(conn::ServerConfig12::new(
                Arc::clone(&shared),
                Arc::clone(&own),
                &plan,
            ))
        };
        let engine = match plan.versions {
            Versions::Tls12 => ServerEngine::Tls12(tls12()),
            Versions::Tls13 => ServerEngine::Tls13(tls13()),
            Versions::Both => ServerEngine::Both {
                tls13: tls13(),
                tls12: tls12(),
            },
        };
        Ok((
            Self {
                plan,
                engine,
                broker: Broker::for_key(own.key()),
                common: shared,
            },
            alpn,
        ))
    }
}
