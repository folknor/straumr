//! Compile checked requests into immutable engine settings.
use super::super::HandshakeSigner;
use super::super::config::{ClientSettings, ServerSettings, Versions};
use super::super::conn;

use super::super::opts::{ClientCommon, EngineCommon, EngineIdentity, ServerCommon};
use super::super::plan::ServerPlan;
use super::super::policy::{Offer, Resolved};
use super::super::trust::{ServerAuth, VerificationPlan};
use alloc::sync::Arc;
use straumr_crypto::rng::EntropySource;

/// What every connection of a [`ClientConfig`](super::super::ClientConfig) is made from.
#[derive(Clone)]
pub(crate) struct ClientEngines {
    pub(crate) common: Arc<ClientCommon>,
    pub(crate) plan: Arc<Offer>,
    pub(crate) signer: Option<Arc<dyn HandshakeSigner>>,
    pub(crate) rng: Arc<dyn EntropySource>,
}

impl ClientEngines {
    pub(crate) fn new(
        settings: &ClientSettings,
        trust: &ServerAuth,
        (resolved, alpn_protocols): (Resolved<Offer>, super::AlpnOffer),
    ) -> Self {
        let Resolved {
            plan,
            signing,
            signatures,
            issuers,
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
        let verification = VerificationPlan::compile(
            trust,
            common.certificate_verifier.clone(),
            &signatures,
            &issuers,
        );
        let identity = identity.as_ref();
        let own = identity.map(|id| Arc::new(EngineIdentity::new(id, signing)));
        Self {
            common: Arc::new(ClientCommon {
                core: EngineCommon::new(common, signatures, issuers),
                alpn_protocols,
                verification,
                request_stapled_crl: *request_stapled_crl,
                certificate_message: *certificate_message,
                identity: own,
            }),
            plan: Arc::new(plan),
            signer: identity.and_then(|id| id.signer().cloned()),
            rng: Arc::clone(&common.rng),
        }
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
    pub(crate) signer: Option<Arc<dyn HandshakeSigner>>,
    pub(crate) rng: Arc<dyn EntropySource>,
}

impl ServerEngines {
    pub(crate) fn new(settings: &ServerSettings, resolved: Resolved<ServerPlan>) -> Self {
        let Resolved {
            plan,
            signing,
            signatures,
            issuers,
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
            core: EngineCommon::new(common, signatures, issuers),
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
        Self {
            plan,
            engine,
            signer: identity.identity().signer().cloned(),
            rng: Arc::clone(&common.rng),
            common: shared,
        }
    }
}
