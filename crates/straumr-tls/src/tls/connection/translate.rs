//! From a [`Config`] to the engines' own configurations: one translator per
//! (version, role), each built once per configuration and shared by every
//! connection made from it, plus the verifier a client engine runs.

use crate::tls::ReferenceName;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::super::config::{Config, ConfigError, NameCheck, PlatformVerifier, ServerAuth};
use super::super::error::{AlertDescription, Error};
use super::super::opts::EngineCommon;
use super::super::version::ProtocolVersion;
use super::super::{CertificateError, CertificateReason, VerifierError};
use super::{ConfigRng, config_rng};

/// A platform verifier with what the configuration adds to it.
struct Platform {
    verifier: PlatformVerifier,
    /// For classifying a refusal.
    policy: crate::signature_registry::SignaturePolicy,
    #[cfg(feature = "system-trust")]
    issuers: super::super::IssuerPolicy,
}
impl Platform {
    fn ask(&self, peer: &super::super::PeerCertificates<'_>) -> Result<(), VerifierError> {
        match &self.verifier {
            PlatformVerifier::Opaque(verifier) => verifier.verify(peer),
            #[cfg(feature = "system-trust")]
            PlatformVerifier::System(verifier) => {
                let path = verifier.accepted_path(peer)?;
                crate::system::judge(peer, &path, &self.issuers)
            }
        }
    }
}
impl super::super::CertificateVerifier for Platform {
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
            straumr_diagnostics::report!(straumr_diagnostics::Event::TlsPlatformNameMissing);
            return Err(Error::MissingServerName.into());
        };
        let check = if peer.name_exempt {
            NameCheck::Exempt
        } else {
            NameCheck::Required
        };
        super::super::pki::platform_leaf(leaf, name, check)?;
        self.ask(peer).map_err(|answer| match answer {
            // The verifier did not say it, so look at the certificate. Only for
            // an answer that is about the chain as a whole or about its leaf,
            // and that says no more than that the issuer is unknown.
            VerifierError::Refused(refusal)
                if issuer_unknown(&refusal)
                    && crate::x509::Certificate::parse_der(leaf)
                        .is_ok_and(|c| super::super::pki::is_self_signed(&c, &self.policy)) =>
            {
                VerifierError::Refused(refusal.with_reason(CertificateReason::SelfSigned).at(0))
            }
            answer => answer,
        })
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

/// The verifier a client engine runs: a platform verifier wrapped with the
/// configuration's policies, or the configured one.
/// `Config::validate` already refused a platform verifier beside any other
/// trust input.
fn client_verifier(cfg: &Config) -> Option<Arc<dyn super::super::CertificateVerifier>> {
    match &cfg.server_auth {
        ServerAuth::Platform(verifier, _) => Some(Arc::new(Platform {
            verifier: verifier.clone(),
            policy: cfg.signature_policy.clone(),
            #[cfg(feature = "system-trust")]
            issuers: cfg.issuer_policy.clone(),
        })),
        _ => cfg.certificate_verifier.clone(),
    }
}

pub(super) fn common(cfg: &Config) -> Arc<EngineCommon> {
    Arc::clone(
        cfg.engines
            .common
            .get_or_init(|| Arc::new(EngineCommon::new(cfg, client_verifier(cfg)))),
    )
}

fn tls13_client_config(cfg: &Config) -> super::super::conn::ClientConfig {
    let mut cc = super::super::conn::ClientConfig::from_common(common(cfg));
    if let Some(groups) = &cfg.key_shares {
        cc.key_share_groups = groups.iter().map(|g| g.to_wire()).collect();
    }
    if let Some(groups) = &cfg.key_exchange_groups {
        cc.groups = groups.iter().map(|g| g.to_wire()).collect();
    }
    cc.offer_tls12 = cfg.spans_tls12_and_tls13();
    cc
}

pub(super) fn build_tls13_client(
    cfg: &Config,
) -> Result<super::super::conn::ClientConnection, Error> {
    let cc = cfg
        .engines
        .client13
        .get_or_init(|| tls13_client_config(cfg))
        .clone();
    super::super::conn::ClientConnection::new(cc, cfg.server_name.clone(), &mut config_rng(cfg)?)
}

fn groups12(groups: Option<&[super::super::NamedGroup]>) -> Vec<super::super::codec::NamedGroup> {
    let Some(groups) = groups else {
        return super::super::codec::NamedGroup::TLS12.to_vec();
    };
    let wire: Vec<_> = groups
        .iter()
        .map(|g| g.to_wire())
        .filter(|g| super::super::codec::NamedGroup::TLS12.contains(g))
        .collect();
    debug_assert!(
        !wire.is_empty(),
        "version_plan excludes TLS 1.2 without a usable group"
    );
    wire
}

/// Assembles the per-engine TLS 1.2 client config from the public `Config`.
/// Shared by [`build_tls12_client`] (fresh handshake) and
/// [`Downgrade::adopt`] (version-spanning downgrade).
fn tls12_client_config(cfg: &Config) -> super::super::conn::ClientConfig12 {
    let mut cc = super::super::conn::ClientConfig12::from_common(common(cfg));
    cc.groups = groups12(cfg.key_exchange_groups.as_deref());
    cc
}

fn client12(cfg: &Config) -> super::super::conn::ClientConfig12 {
    cfg.engines
        .client12
        .get_or_init(|| tls12_client_config(cfg))
        .clone()
}

/// What a version-spanning client keeps to build its TLS 1.2 engine should
/// the server pick 1.2: built when the connection is, so the downgrade needs
/// no configuration.
pub(super) struct Downgrade {
    config: super::super::conn::ClientConfig12,
    server_name: Option<ReferenceName>,
    rng: ConfigRng,
}

impl Downgrade {
    /// What a version-spanning client keeps for a downgrade, or why it
    /// cannot have one: that fails only a server that does pick TLS 1.2.
    pub(super) fn new(cfg: &Config) -> Result<Self, Error> {
        Ok(Downgrade {
            config: client12(cfg),
            server_name: cfg.server_name.clone(),
            rng: config_rng(cfg)?,
        })
    }
    /// A TLS 1.2 client that adopts an already-sent (hybrid) ClientHello. No
    /// new ClientHello is emitted; the engine resumes at `WaitServerHello`
    /// with the transcript seeded by `sent_ch`.
    pub(super) fn adopt(
        self,
        sent_ch: &[u8],
        signing_seed: Option<super::super::crypto::sign::SigningSeed>,
    ) -> Result<super::super::conn::ClientConnection12, Error> {
        let Downgrade {
            config,
            server_name,
            mut rng,
        } = self;
        super::super::conn::ClientConnection12::adopt_sent_client_hello(
            config,
            server_name,
            sent_ch,
            signing_seed,
            &mut rng,
        )
    }
}

pub(super) fn build_tls12_client(
    cfg: &Config,
) -> Result<super::super::conn::ClientConnection12, Error> {
    let cc = client12(cfg);
    super::super::conn::ClientConnection12::new(cc, cfg.server_name.clone(), &mut config_rng(cfg)?)
}

fn tls13_server_config(cfg: &Config) -> Result<super::super::conn::ServerConfig, Error> {
    let common = common(cfg);
    let identity = common
        .identity
        .clone()
        .ok_or(ConfigError::MissingIdentity)?;
    let mut sc = super::super::conn::ServerConfig::from_common(common, identity);
    sc.stapled_crl = cfg.stapled_crl.clone();
    #[cfg(test)]
    sc.chain_ocsp_responses
        .clone_from(&cfg.chain_ocsp_responses);
    sc.preferred_key_exchange_group = cfg.preferred_key_exchange_group;
    if let Some(groups) = &cfg.key_exchange_groups {
        sc.groups = groups.iter().map(|g| g.to_wire()).collect();
    }
    sc.cipher_suites = server_suites(cfg, ProtocolVersion::TLSv1_3);
    Ok(sc)
}

/// Only an absent restriction selects the defaults. A present list may
/// project to no suites at all for one of the versions.
fn server_suites(cfg: &Config, version: ProtocolVersion) -> Vec<crate::tls::crypto::SuiteParams> {
    match &cfg.cipher_suites {
        None => crate::tls::crypto::default_suites(version),
        Some(list) => list
            .iter()
            .map(|s| s.params())
            .filter(|s| s.version() == version)
            .collect(),
    }
}

/// The TLS 1.3 server engine configuration, translated once per `Config`
/// and shared by every connection built from it.
pub(super) fn server13(cfg: &Config) -> Result<Arc<super::super::conn::ServerConfig>, Error> {
    cfg.engines
        .server13
        .get_or_init(|| tls13_server_config(cfg).map(Arc::new))
        .clone()
}

/// [`server13`] for the TLS 1.2 engine.
pub(super) fn server12(cfg: &Config) -> Result<Arc<super::super::conn::ServerConfig12>, Error> {
    cfg.engines
        .server12
        .get_or_init(|| tls12_server_config(cfg).map(Arc::new))
        .clone()
}

pub(super) fn build_tls13_server(
    cfg: &Config,
) -> Result<super::super::conn::ServerConnection<ConfigRng>, Error> {
    Ok(super::super::conn::ServerConnection::new(
        server13(cfg)?,
        config_rng(cfg)?,
    ))
}

pub(super) fn build_tls12_server(
    cfg: &Config,
) -> Result<super::super::conn::ServerConnection12<ConfigRng>, Error> {
    Ok(super::super::conn::ServerConnection12::new(
        server12(cfg)?,
        config_rng(cfg)?,
    ))
}

/// The TLS 1.2 engine configuration for a server built from `cfg`.
fn tls12_server_config(cfg: &Config) -> Result<super::super::conn::ServerConfig12, Error> {
    let common = common(cfg);
    let identity = common
        .identity
        .clone()
        .ok_or(ConfigError::MissingIdentity)?;
    let mut sc = super::super::conn::ServerConfig12::from_common(common, identity);
    sc.groups = groups12(cfg.key_exchange_groups.as_deref());
    sc.cipher_suites = server_suites(cfg, ProtocolVersion::TLSv1_2);
    // The sentinel describes the original offer, before projecting onto 1.2.
    sc.supports_tls13 = cfg.max_version == ProtocolVersion::TLSv1_3
        && super::super::crypto::restriction_allows(
            cfg.cipher_suites.as_deref(),
            ProtocolVersion::TLSv1_3,
        );
    Ok(sc)
}
