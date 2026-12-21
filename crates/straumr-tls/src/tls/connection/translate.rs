//! From a [`Config`] to the engines' own configurations: one translator per
//! (version, role), each built once per configuration and shared by every
//! connection made from it, plus the verifier a client engine runs.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::super::config::{Config, ConfigError, ServerAuth};
use super::super::conn::ResumptionSessionKind;
use super::super::error::{AlertDescription, Error};
use super::super::opts::EngineCommon;
use super::super::version::ProtocolVersion;
use super::resumption::{PreparedClient, ResumptionSession};
use super::{ConfigRng, config_rng};

/// A platform verifier, with the configuration's signature policy for
/// classifying a refusal.
struct Platform(
    Arc<dyn super::super::CertificateVerifier>,
    crate::signature_registry::SignaturePolicy,
);
impl super::super::CertificateVerifier for Platform {
    fn blocks(&self) -> bool {
        self.0.blocks()
    }
    fn verify(&self, peer: &super::super::PeerCertificates<'_>) -> Result<(), AlertDescription> {
        self.check(peer).map_err(|e| e.alert())
    }
    fn check(&self, peer: &super::super::PeerCertificates<'_>) -> Result<(), Error> {
        let bad = Error::CertificateRejected(AlertDescription::BadCertificate);
        let Some(leaf) = peer.chain.first() else {
            return Err(bad);
        };
        let Some(name) = peer.server_name else {
            straumr_diagnostics::report!(straumr_diagnostics::Event::TlsPlatformNameMissing);
            return Err(bad);
        };
        super::super::pki::platform_leaf(leaf, name).map_err(|e| match e {
            Error::CertificateNameMismatch => e,
            _ => bad,
        })?;
        self.0.verify(peer).map_err(|alert| {
            // The alert cannot say it, so look at the certificate.
            if alert == AlertDescription::UnknownCa
                && crate::x509::Certificate::from_der(leaf.clone())
                    .is_ok_and(|c| super::super::pki::is_self_signed(&c, &self.1))
            {
                Error::SelfSignedCertificate
            } else {
                Error::CertificateRejected(alert)
            }
        })
    }
}

/// The verifier a client engine runs: a platform verifier wrapped with the
/// configuration's signature policy, or the configured one.
/// `Config::validate` already refused a platform verifier beside any other
/// trust input.
fn client_verifier(cfg: &Config) -> Option<Arc<dyn super::super::CertificateVerifier>> {
    match &cfg.server_auth {
        ServerAuth::Platform(verifier) => Some(Arc::new(Platform(
            std::sync::Arc::<_>::clone(verifier),
            cfg.signature_policy.clone(),
        ))),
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

/// The client's intended server name, used for SNI and (when enabled) hostname
/// verification. A name is **required only when the certificate is checked** -
/// without it there is nothing to check the peer certificate against, so a
/// missing name is a misconfiguration. With verification off (e.g. connecting to
/// a device by IP), the name is optional; an empty string means "no SNI, no
/// hostname check", which the engines honour by omitting the SNI extension.
fn resolve_server_name<'a>(
    server_name: Option<&'a str>,
    auth: &ServerAuth,
) -> Result<&'a str, Error> {
    match server_name {
        Some("") if auth.requires_name() => Err(Error::MissingServerName),
        Some(name) => Ok(name),
        None if !auth.requires_name() => Ok(""),
        None => Err(Error::MissingServerName),
    }
}

fn tls13_client_config(cfg: &Config) -> super::super::conn::ClientConfig {
    let mut cc = super::super::conn::ClientConfig::from_common(common(cfg));
    cc.psk_modes = cfg.psk_modes.clone();
    cc.external_psks = cfg.external_psks.clone();
    if let Some(groups) = &cfg.key_shares {
        cc.key_share_groups = groups.iter().map(|g| g.to_wire()).collect();
    }
    if let Some(groups) = &cfg.key_exchange_groups {
        cc.groups = groups.iter().map(|g| g.to_wire()).collect();
    }
    cc.offer_tls12 = cfg.spans_tls12_and_tls13();
    cc
}

/// The TLS 1.3 client engine configuration for one connection: the
/// configuration's translation, made once and shared, plus the session
/// this connection offers.
fn client13(
    cfg: &Config,
    resumption: Option<&ResumptionSession>,
) -> super::super::conn::ClientConfig {
    let mut cc = cfg
        .engines
        .client13
        .get_or_init(|| tls13_client_config(cfg))
        .clone();
    match resumption {
        Some(ResumptionSession(ResumptionSessionKind::Tls13(s), _)) => {
            cc = cc.with_session(s.clone());
        }
        // A stored 1.2 session presents its ticket in the hybrid hello; the
        // downgraded engine picks the rest of it up through `client12`.
        Some(ResumptionSession(ResumptionSessionKind::Tls12(s), _)) if cc.offer_tls12 => {
            cc.tls12_session = Some(s.clone());
        }
        _ => {}
    }
    cc
}

pub(super) fn build_tls13_client(
    cfg: &Config,
    prepared: &PreparedClient,
) -> Result<super::super::conn::ClientConnection, Error> {
    let cc = client13(cfg, prepared.resumption.as_ref());
    let server_name = resolve_server_name(prepared.name.as_deref(), &cfg.server_auth)?;
    super::super::conn::ClientConnection::new(cc, server_name, &mut config_rng(cfg)?)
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

/// The TLS 1.2 client engine configuration for one connection: the shared
/// translation plus the RFC 5077 ticket session this connection offers (a
/// 1.3 session is ignored here - version mismatch).
fn client12(
    cfg: &Config,
    resumption: Option<&ResumptionSession>,
) -> super::super::conn::ClientConfig12 {
    let mut cc = cfg
        .engines
        .client12
        .get_or_init(|| tls12_client_config(cfg))
        .clone();
    if let Some(ResumptionSession(ResumptionSessionKind::Tls12(s), _)) = resumption {
        cc = cc.with_session(s.clone());
    }
    cc
}

/// What a version-spanning client keeps to build its TLS 1.2 engine should
/// the server pick 1.2: built when the connection is, so the downgrade needs
/// no configuration.
pub(super) struct Downgrade {
    config: super::super::conn::ClientConfig12,
    server_name: String,
    rng: ConfigRng,
}

impl Downgrade {
    /// What a version-spanning client keeps for a downgrade, or why it
    /// cannot have one: that fails only a server that does pick TLS 1.2.
    pub(super) fn new(cfg: &Config, prepared: &PreparedClient) -> Result<Self, Error> {
        Ok(Downgrade {
            config: client12(cfg, prepared.resumption.as_ref()),
            server_name: resolve_server_name(prepared.name.as_deref(), &cfg.server_auth)?.into(),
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
            &server_name,
            sent_ch,
            signing_seed,
            &mut rng,
        )
    }
}

pub(super) fn build_tls12_client(
    cfg: &Config,
    prepared: &PreparedClient,
) -> Result<super::super::conn::ClientConnection12, Error> {
    let cc = client12(cfg, prepared.resumption.as_ref());
    let server_name = resolve_server_name(prepared.name.as_deref(), &cfg.server_auth)?;
    super::super::conn::ClientConnection12::new(cc, server_name, &mut config_rng(cfg)?)
}

fn tls13_server_config(cfg: &Config) -> Result<super::super::conn::ServerConfig, Error> {
    let common = common(cfg);
    let identity = match &common.identity {
        Some(id) => Arc::clone(id),
        // A PSK-only server can never select a certificate signature scheme.
        None if !cfg.external_psks.is_empty() => {
            Arc::new(crate::tls::opts::EngineIdentity::from_key(
                Vec::new(),
                crate::tls::SigningKey::External {
                    schemes: Vec::new(),
                },
            ))
        }
        None => return Err(ConfigError::MissingIdentity.into()),
    };
    let mut sc = super::super::conn::ServerConfig::from_common(common, identity);
    sc.psk_modes = cfg.psk_modes.clone();
    sc.external_psks = cfg.external_psks.clone();
    sc.max_early_data_size = cfg.max_early_data_size;
    if let Some(window) = &cfg.replay_window {
        sc.replay_window = window.clone();
    }
    sc.stapled_crl = cfg.stapled_crl.clone();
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
        None => crate::tls::crypto::supported_suites_for(version).to_vec(),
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
