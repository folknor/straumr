//! What connections share: everything the engines need, worked out once when a
//! configuration is built, plus the verifier a client engine runs. Nothing in here can
//! fail for a peer.

use crate::tls::ReferenceName;
use alloc::sync::Arc;
use straumr_crypto::rng::EntropySource;

use super::super::config::{ClientSettings, ServerSettings, Versions};
use super::super::conn;
use super::super::error::{AlertDescription, Error};
use super::super::opts::{ClientCommon, EngineCommon, EngineIdentity, ServerCommon};
use super::super::plan::{ClientPlan, ServerPlan};
use super::super::policy::{Offer, Resolved};
use super::super::trust::{NameCheck, PlatformVerifier, ServerAuth};
use super::super::{
    CertificateError, CertificateReason, CertificateVerifier, HandshakeSigner, RootCertStore,
    VerifierError,
};
use super::ConfigRng;

/// A platform verifier with what the configuration adds to it.
struct Platform {
    verifier: PlatformVerifier,
    /// The signatures this configuration accepts. They judge the path that the system
    /// accepted, and tell whether the leaf of a refused one signed itself.
    policy: crate::signature_registry::SignaturePolicy,
    #[cfg(feature = "system-trust")]
    issuers: super::super::IssuerPolicy,
}
impl Platform {
    /// Nobody tells what a verifier of the caller's trusts.
    fn supplied(&self, _leaf: &[u8]) -> bool {
        match &self.verifier {
            PlatformVerifier::Opaque(_) => false,
            #[cfg(feature = "system-trust")]
            PlatformVerifier::System(verifier) => verifier.supplied(_leaf),
        }
    }
    fn ask(&self, peer: &super::super::PeerCertificates<'_>) -> Result<(), VerifierError> {
        let explained = |answer| self.explained(peer.chain.leaf(), answer);
        match &self.verifier {
            PlatformVerifier::Opaque(verifier) => verifier.verify(peer).map_err(explained),
            #[cfg(feature = "system-trust")]
            PlatformVerifier::System(verifier) => {
                let path = verifier.accepted_path(peer).map_err(explained)?;
                // This says itself what is wrong.
                crate::system::judge(peer, &path, &self.issuers, &self.policy)
            }
        }
    }
    /// The answer of a verifier that cannot say that a leaf signed itself. Look at the
    /// certificate then, but only for an answer that is about the chain as a whole or about
    /// its leaf, and that says no more than that the issuer is unknown.
    fn explained(&self, leaf: &[u8], answer: VerifierError) -> VerifierError {
        match answer {
            VerifierError::Refused(refusal)
                if issuer_unknown(&refusal)
                    && crate::x509::Certificate::parse_der(leaf)
                        .is_ok_and(|c| super::super::pki::is_self_signed(&c, &self.policy)) =>
            {
                VerifierError::Refused(refusal.with_reason(CertificateReason::SelfSigned).at(0))
            }
            answer => answer,
        }
    }
}
impl CertificateVerifier for Platform {
    fn blocks(&self) -> bool {
        match &self.verifier {
            PlatformVerifier::Opaque(verifier) => verifier.blocks(),
            #[cfg(feature = "system-trust")]
            PlatformVerifier::System(_) => true,
        }
    }
    fn verify(&self, peer: &super::super::PeerCertificates<'_>) -> Result<(), VerifierError> {
        let leaf = peer.chain.leaf();
        // Not reached: `Connection::client` refuses a configuration that needs
        // a name and has none, before there is a server to ask about. It would
        // be the fault of that configuration and never the certificate's.
        let Some(name) = peer.server_name else {
            return Err(Error::MissingServerName.into());
        };
        let check = if peer.name_exempt {
            NameCheck::Exempt
        } else {
            NameCheck::Required
        };
        super::super::pki::platform_leaf(leaf, name, check, self.supplied(leaf))?;
        self.ask(peer)
    }
}

fn issuer_unknown(refusal: &CertificateError) -> bool {
    refusal.alert() == AlertDescription::UnknownCa
        && match refusal.reason() {
            CertificateReason::UnknownIssuer => matches!(refusal.position(), None | Some(0)),
            CertificateReason::Verifier { code: None } => refusal.position().is_none(),
            _ => false,
        }
}

/// What every connection of a [`ClientConfig`](super::super::ClientConfig) is made from.
pub(crate) struct ClientEngines {
    pub(crate) common: Arc<ClientCommon>,
    pub(crate) plan: ClientPlan,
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
            signatures,
            issuers,
        } = resolved;
        // Exhaustive, so that no setting is forgotten.
        let ClientSettings {
            policy: _,
            common,
            identity,
            request_stapled_crl,
        } = settings;
        // The verifier that runs: that of the platform with what this adds to it, or the
        // one of the caller's that stands beside the built-in check.
        let verifier: Option<Arc<dyn CertificateVerifier>> = match trust {
            ServerAuth::Platform { verifier, .. } => Some(Arc::new(Platform {
                verifier: verifier.clone(),
                policy: signatures.clone(),
                #[cfg(feature = "system-trust")]
                issuers: issuers.clone(),
            })),
            _ => common.certificate_verifier.clone(),
        };
        let identity = identity.as_ref();
        let own = identity.map(|id| Arc::new(EngineIdentity::new(id, &signatures)));
        Self {
            common: Arc::new(ClientCommon {
                core: EngineCommon::new(common, verifier, signatures, issuers),
                // The other sources never ask for these.
                roots: trust
                    .roots()
                    .map_or_else(RootCertStore::new, RootCertStore::clone),
                request_stapled_crl: *request_stapled_crl,
                chain_status: trust.chain_status(),
                name_check: trust.name_check(),
                identity: own,
            }),
            offer: Arc::new(Offer::of(&plan)),
            plan,
            signer: identity.and_then(|id| id.signer().cloned()),
            rng: Arc::clone(&common.rng),
        }
    }

    pub(super) fn tls13(
        &self,
        server_name: Option<ReferenceName>,
    ) -> Result<conn::ClientConnection, Error> {
        let config = conn::ClientConfig::new(Arc::clone(&self.common), self.plan.clone());
        conn::ClientConnection::new(config, server_name, &mut ConfigRng::new(&self.rng))
    }

    fn tls12_config(&self) -> conn::ClientConfig12 {
        conn::ClientConfig12::new(Arc::clone(&self.common), self.plan.clone())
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
    /// with the transcript seeded by `sent_ch`.
    pub(super) fn adopt(
        self,
        sent_ch: &[u8],
        signing_seed: Option<super::super::crypto::sign::SigningSeed>,
    ) -> Result<conn::ClientConnection12, Error> {
        let Downgrade {
            config,
            server_name,
            mut rng,
        } = self;
        conn::ClientConnection12::adopt_sent_client_hello(
            config,
            server_name,
            sent_ch,
            signing_seed,
            &mut rng,
        )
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
        let own = Arc::new(EngineIdentity::new(identity.identity(), &signatures));
        let verifier = common.certificate_verifier.clone();
        let shared = Arc::new(ServerCommon {
            core: EngineCommon::new(common, verifier, signatures, issuers),
            client_auth: client_auth.clone(),
            stapled_ocsp_response: identity.ocsp_response().map(<[u8]>::to_vec),
            prefer_client_order: policy.follows_client_order(),
        });
        let tls13 = || {
            Arc::new(conn::ServerConfig::new(
                Arc::clone(&shared),
                Arc::clone(&own),
                &plan,
                identity.crl().map(<[u8]>::to_vec),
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
