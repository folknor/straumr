//! What connections share: everything the engines need, worked out once when a
//! configuration is built, plus the verifier a client engine runs. Nothing in here can
//! fail for a peer.

use crate::tls::ReferenceName;
use alloc::sync::Arc;
use straumr_crypto::rng::EntropySource;

use super::super::HandshakeSigner;
use super::super::config::{ClientSettings, ServerSettings, Versions};
use super::super::conn;
use super::super::error::Error;
use super::super::opts::{ClientCommon, EngineCommon, EngineIdentity, ServerCommon};
use super::super::plan::{ClientPlan, ServerPlan};
use super::super::policy::{Offer, Resolved};
use super::super::trust::{ServerAuth, VerificationPlan};
use super::ConfigRng;

/// What every connection of a [`ClientConfig`](super::super::ClientConfig) is made from.
pub(crate) struct ClientEngines {
    pub(crate) common: Arc<ClientCommon>,
    pub(crate) plan: Arc<ClientPlan>,
    /// The plan again, for whoever asks.
    pub(crate) offer: Arc<Offer>,
    pub(crate) signer: Option<Arc<dyn HandshakeSigner>>,
    pub(crate) rng: Arc<dyn EntropySource>,
}

impl ClientEngines {
    pub(crate) fn new(
        settings: &ClientSettings,
        trust: &ServerAuth,
        resolved: Resolved<ClientPlan>,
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
            alpn_protocols,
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
                alpn_protocols: alpn_protocols.clone(),
                verification,
                request_stapled_crl: *request_stapled_crl,
                certificate_message: *certificate_message,
                identity: own,
            }),
            offer: Arc::new(Offer::of(&plan)),
            plan: Arc::new(plan),
            signer: identity.and_then(|id| id.signer().cloned()),
            rng: Arc::clone(&common.rng),
        }
    }

    pub(super) fn tls13(
        &self,
        server_name: Option<ReferenceName>,
    ) -> Result<conn::ClientConnection, Error> {
        let config = conn::ClientConfig::new(Arc::clone(&self.common), Arc::clone(&self.plan));
        conn::ClientConnection::new(config, server_name, &mut ConfigRng::new(&self.rng))
    }

    fn tls12_config(&self) -> conn::ClientConfig12 {
        conn::ClientConfig12::new(Arc::clone(&self.common), Arc::clone(&self.plan))
    }

    pub(super) fn tls12(
        &self,
        server_name: Option<ReferenceName>,
    ) -> Result<conn::ClientConnection12, Error> {
        let config = self.tls12_config();
        conn::ClientConnection12::new(config, server_name, &mut ConfigRng::new(&self.rng))
    }

    pub(super) fn downgrade(&self, server_name: Option<ReferenceName>) -> Downgrade {
        Downgrade {
            config: self.tls12_config(),
            server_name,
            rng: ConfigRng::new(&self.rng),
        }
    }
}

/// What a version-spanning client keeps to build its TLS 1.2 engine should
/// the server pick 1.2: built when the connection is, so the downgrade needs
/// no configuration.
pub(super) struct Downgrade {
    config: conn::ClientConfig12,
    server_name: Option<ReferenceName>,
    rng: ConfigRng,
}

impl Downgrade {
    /// A TLS 1.2 client that adopts an already-sent (hybrid) ClientHello. No
    /// new ClientHello is emitted; the engine resumes at `WaitServerHello`
    /// with the original transcript.
    pub(super) fn adopt(self, hello: conn::SentHello) -> Result<conn::ClientConnection12, Error> {
        let Downgrade {
            config,
            server_name,
            mut rng,
        } = self;
        conn::ClientConnection12::adopt_sent_client_hello(config, server_name, hello, &mut rng)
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
