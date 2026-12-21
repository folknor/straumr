//! From a [`Config`] to the engines' own configurations: one translator per
//! (version, role), each built once per configuration and shared by every
//! connection made from it, plus the verifier a client engine runs.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::super::config::{Config, ConfigError, ServerAuth};
use super::super::conn::ResumptionSessionKind;
use super::super::error::{AlertDescription, Error};
use super::super::opts::{ClientOpts, CommonOpts, ServerOpts};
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
pub(super) fn client_verifier(
    cfg: &Config,
    configured: &Option<Arc<dyn super::super::CertificateVerifier>>,
) -> Option<Arc<dyn super::super::CertificateVerifier>> {
    match &cfg.server_auth {
        ServerAuth::Platform(verifier) => Some(Arc::new(Platform(
            std::sync::Arc::<_>::clone(verifier),
            cfg.signature_policy.clone(),
        ))),
        _ => configured.clone(),
    }
}

/// Whether a client checks the server's certificate at all.
fn verifies(cfg: &Config) -> bool {
    !matches!(cfg.server_auth, ServerAuth::Dangerous)
}

/// The client's intended server name, used for SNI and (when enabled) hostname
/// verification. A name is **required only when the certificate is checked** -
/// without it there is nothing to check the peer certificate against, so a
/// missing name is a misconfiguration. With verification off (e.g. connecting to
/// a device by IP), the name is optional; an empty string means "no SNI, no
/// hostname check", which the engines honour by omitting the SNI extension.
fn resolve_server_name(
    server_name: Option<&str>,
    verify_certificates: bool,
) -> Result<&str, Error> {
    match server_name {
        Some("") if verify_certificates => Err(Error::MissingServerName),
        Some(name) => Ok(name),
        None if !verify_certificates => Ok(""),
        None => Err(Error::MissingServerName),
    }
}
fn tls13_client_config(cfg: &Config) -> Result<super::super::conn::ClientConfig, Error> {
    let parts = cfg.parts();
    let CommonOpts {
        clock,
        min_version: _,
        max_version,
        identity,
        roots,
        crls,
        signature_policy,
        verification_time,
        alpn_protocols,
        record_size_limit,
        cipher_suites,
        key_exchange_groups,
        require_extended_master_secret,
        server_cert_type_preference,
        client_cert_type_preference,
        raw_public_key_spki,
        key_log,
        rng,
        signer,
        psk_modes,
        external_psks,
        certificate_verifier,
    } = parts.common;
    let ClientOpts {
        server_name,
        verify_certificates,
        key_shares,
        expected_raw_public_keys,
        resumption,
    } = parts.client;
    let _ = (
        max_version,
        require_extended_master_secret,
        rng,
        signer,
        server_name,
    );

    let mut cc = super::super::conn::ClientConfig::new(roots.clone());
    cc.clock = Arc::clone(clock);
    cc.verify_certificates = verify_certificates;
    cc.certificate_verifier = client_verifier(cfg, certificate_verifier);
    cc.psk_modes = psk_modes.to_vec();
    cc.external_psks = external_psks.to_vec();
    if let Some(groups) = key_shares {
        cc.key_share_groups = groups.iter().map(|g| g.to_wire()).collect();
    }
    if let Some(groups) = key_exchange_groups {
        // Fail closed on an empty restriction (see `Config::key_exchange_groups`).
        if groups.is_empty() {
            return Err(Error::HandshakeFailure);
        }
        cc.groups = groups.iter().map(|g| g.to_wire()).collect();
    }
    cc.cipher_suites = cipher_suites.map(<[u16]>::to_vec);
    // Offer TLS 1.2 alongside 1.3 when the configured range spans down
    // to 1.2 - so a 1.2-only server can negotiate and the engine can
    // downgrade, whatever session is stored. Pinned `min == 1.3` keeps
    // a pure 1.3 ClientHello. A stored 1.3 session rides as a PSK
    // offer next to the 1.2 suites; a stored 1.2 session presents its
    // ticket, and the downgraded engine picks the rest of it up
    // through `tls12_client_config`.
    cc.offer_tls12 = cfg.spans_tls12_and_tls13();
    // The stored session is each connection's own: `client13` adds it.
    let _ = resumption;
    if let Some(rsl) = record_size_limit {
        cc = cc.with_record_size_limit(rsl);
    }
    if !alpn_protocols.is_empty() {
        cc = cc.with_alpn(alpn_protocols.to_vec());
    }
    if !crls.is_empty() {
        cc = cc.with_crls(crls.clone());
    }
    if let Some(t) = verification_time {
        cc.verification_time = Some(t.clone());
    }
    cc = cc.with_signature_policy(signature_policy.clone());
    if let Some(id) = identity {
        cc = cc.with_client_cert(super::super::conn::ClientCertConfig::from_key(
            id.cert_chain.clone(),
            id.key.clone(),
        ));
    }
    cc = cc.with_server_cert_type_preference(server_cert_type_preference.to_vec());
    cc = cc.with_client_cert_type_preference(client_cert_type_preference.to_vec());
    for spki in expected_raw_public_keys {
        cc = cc.add_expected_raw_public_key(spki.clone());
    }
    if let Some(spki) = raw_public_key_spki {
        cc = cc.with_client_raw_public_key_spki(spki.to_vec());
    }
    cc.key_log = key_log.clone();
    Ok(cc)
}

/// The TLS 1.3 client engine configuration for one connection: the
/// configuration's translation, made once and shared, plus the session
/// this connection offers.
fn client13(
    cfg: &Config,
    resumption: Option<&ResumptionSession>,
) -> Result<super::super::conn::ClientConfig, Error> {
    let mut cc = cfg
        .engines
        .client13
        .get_or_init(|| tls13_client_config(cfg))
        .clone()?;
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
    Ok(cc)
}

pub(super) fn build_tls13_client(
    cfg: &Config,
    prepared: &PreparedClient,
) -> Result<super::super::conn::ClientConnection, Error> {
    let cc = client13(cfg, prepared.resumption.as_ref())?;
    let server_name = resolve_server_name(prepared.name.as_deref(), verifies(cfg))?;
    super::super::conn::ClientConnection::new(cc, server_name, &mut config_rng(cfg)?)
}

fn groups12(
    groups: Option<&[super::super::NamedGroup]>,
) -> Result<Vec<super::super::codec::NamedGroup>, Error> {
    let Some(groups) = groups else {
        return Ok(super::super::conn::GROUPS_12.to_vec());
    };
    let wire: Vec<_> = groups
        .iter()
        .map(|g| g.to_wire())
        .filter(|g| super::super::conn::GROUPS_12.contains(g))
        .collect();
    if wire.is_empty() {
        return Err(Error::HandshakeFailure);
    }
    Ok(wire)
}

/// Assembles the per-engine TLS 1.2 client config from the public `Config`.
/// Shared by [`build_tls12_client`] (fresh handshake) and
/// [`build_tls12_client_adopt`] (version-spanning downgrade).
fn tls12_client_config(cfg: &Config) -> Result<super::super::conn::ClientConfig12, Error> {
    let parts = cfg.parts();
    let CommonOpts {
        clock,
        min_version,
        max_version,
        identity,
        roots,
        crls,
        signature_policy,
        verification_time,
        alpn_protocols,
        record_size_limit,
        cipher_suites,
        key_exchange_groups,
        require_extended_master_secret,
        server_cert_type_preference,
        client_cert_type_preference,
        raw_public_key_spki,
        key_log,
        rng,
        signer,
        psk_modes,
        external_psks,
        certificate_verifier,
    } = parts.common;
    let ClientOpts {
        server_name,
        verify_certificates,
        key_shares,
        expected_raw_public_keys,
        resumption,
    } = parts.client;
    // Inert on the TLS 1.2 engine: RFC 8879 certificate compression and ECH
    // are TLS 1.3 features (see the `Config` field docs); `rng` is drawn
    // through `config_rng`, `signer` through `Connection::drive`, and the
    // caller resolves `server_name`.
    // TLS 1.2 has no key shares (its ECDHE group is picked by the server
    // from `supported_groups`). The PSK key-exchange modes and external
    // PSKs are TLS 1.3 mechanisms (RFC 8446 §4.2.9, §4.2.11): a 1.2
    // handshake is a certificate handshake.
    let _ = (
        rng,
        signer,
        server_name,
        key_shares,
        key_exchange_groups,
        psk_modes,
        external_psks,
    );

    let _ = (min_version, max_version);

    let mut cc = super::super::conn::ClientConfig12::new(roots.clone());
    cc.groups = groups12(key_exchange_groups)?;
    cc.clock = Arc::clone(clock);
    cc.verify_certificates = verify_certificates;
    cc.certificate_verifier = client_verifier(cfg, certificate_verifier);
    cc.cipher_suites = cipher_suites.map(<[u16]>::to_vec);
    if !alpn_protocols.is_empty() {
        cc = cc.with_alpn(alpn_protocols.to_vec());
    }
    if !crls.is_empty() {
        cc = cc.with_crls(crls.clone());
    }
    if let Some(t) = verification_time {
        cc = cc.with_verification_time(t.clone());
    }
    if let Some(rsl) = record_size_limit {
        cc = cc.with_record_size_limit(rsl);
    }
    cc = cc.with_signature_policy(signature_policy.clone());
    cc = cc.with_require_ems(require_extended_master_secret);
    if let Some(id) = identity {
        cc = cc.with_client_cert(super::super::conn::ClientCertConfig::from_key(
            id.cert_chain.clone(),
            id.key.clone(),
        ));
    }
    // RFC 7250 raw public keys, forwarded exactly as to the TLS 1.3 engine so
    // a version-spanning handshake authenticates the peer the same way
    // whichever version is negotiated.
    cc = cc.with_server_cert_type_preference(server_cert_type_preference.to_vec());
    cc = cc.with_client_cert_type_preference(client_cert_type_preference.to_vec());
    for spki in expected_raw_public_keys {
        cc = cc.add_expected_raw_public_key(spki.clone());
    }
    if let Some(spki) = raw_public_key_spki {
        cc = cc.with_client_raw_public_key_spki(spki.to_vec());
    }
    cc.key_log = key_log.clone();
    // The stored session is each connection's own: `client12` adds it.
    let _ = resumption;
    Ok(cc)
}

/// The TLS 1.2 client engine configuration for one connection: the shared
/// translation plus the RFC 5077 ticket session this connection offers (a
/// 1.3 session is ignored here - version mismatch).
fn client12(
    cfg: &Config,
    resumption: Option<&ResumptionSession>,
) -> Result<super::super::conn::ClientConfig12, Error> {
    let mut cc = cfg
        .engines
        .client12
        .get_or_init(|| tls12_client_config(cfg))
        .clone()?;
    if let Some(ResumptionSession(ResumptionSessionKind::Tls12(s), _)) = resumption {
        cc = cc.with_session(s.clone());
    }
    Ok(cc)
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
            config: client12(cfg, prepared.resumption.as_ref())?,
            server_name: resolve_server_name(prepared.name.as_deref(), verifies(cfg))?.into(),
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
    let cc = client12(cfg, prepared.resumption.as_ref())?;
    let server_name = resolve_server_name(prepared.name.as_deref(), verifies(cfg))?;
    super::super::conn::ClientConnection12::new(cc, server_name, &mut config_rng(cfg)?)
}

fn tls13_server_config(cfg: &Config) -> Result<super::super::conn::ServerConfig, Error> {
    let parts = cfg.parts();
    let CommonOpts {
        clock,
        min_version,
        max_version,
        identity,
        roots,
        crls,
        signature_policy,
        verification_time,
        alpn_protocols,
        record_size_limit,
        cipher_suites,
        key_exchange_groups,
        require_extended_master_secret,
        server_cert_type_preference,
        client_cert_type_preference,
        raw_public_key_spki,
        key_log,
        rng,
        signer,
        psk_modes,
        external_psks,
        certificate_verifier,
    } = parts.common;
    let ServerOpts {
        client_auth,
        prefer_server_cipher_order,
        stapled_crl,
        stapled_ocsp_response,
        ticket_key,
        ticket_lifetime,
        max_early_data_size,
        replay_window,
        expected_client_raw_public_keys,
        preferred_key_exchange_group,
    } = parts.server;
    let _ = (
        min_version,
        max_version,
        require_extended_master_secret,
        roots,
        rng,
        signer,
    );

    let mut sc = match identity {
        Some(id) => {
            super::super::conn::ServerConfig::from_key(id.cert_chain.clone(), id.key.clone())
        }
        // RFC 8446 §2.2: a PSK handshake sends no certificate, so a server
        // that only ever serves external PSKs needs none. Without PSKs to
        // serve it could not authenticate itself to anyone.
        None if !external_psks.is_empty() => super::super::conn::ServerConfig::psk_only(),
        None => return Err(ConfigError::MissingIdentity.into()),
    };
    sc = sc.with_ticket_lifetime(ticket_lifetime);
    sc.psk_modes = psk_modes.to_vec();
    sc.external_psks = external_psks.to_vec();
    sc.clock = Arc::clone(clock);
    sc.certificate_verifier = certificate_verifier.clone();
    if !alpn_protocols.is_empty() {
        sc = sc.with_alpn(alpn_protocols.to_vec());
    }
    if !crls.is_empty() {
        sc = sc.with_crls(crls.clone());
    }
    if let Some(ca) = client_auth {
        sc = sc.with_client_auth(ca.roots.clone(), ca.required);
    }
    if let Some(tk) = ticket_key {
        sc = sc.with_ticket_key(*tk.as_bytes());
    }
    if let Some(rsl) = record_size_limit {
        sc = sc.with_record_size_limit(rsl);
    }
    if max_early_data_size > 0 {
        sc = sc.with_max_early_data(max_early_data_size);
    }
    if let Some(rw) = replay_window {
        sc = sc.with_replay_window(rw.clone());
    }
    if let Some(crl) = stapled_crl {
        sc = sc.with_stapled_crl(crl.to_vec());
    }
    if let Some(ocsp) = stapled_ocsp_response {
        sc = sc.with_stapled_ocsp_response(ocsp.to_vec());
    }
    sc = sc.with_server_cert_type_preference(server_cert_type_preference.to_vec());
    sc = sc.with_client_cert_type_preference(client_cert_type_preference.to_vec());
    if let Some(spki) = raw_public_key_spki {
        sc = sc.with_raw_public_key_spki(spki.to_vec());
    }
    for spki in expected_client_raw_public_keys {
        sc = sc.add_expected_client_raw_public_key(spki.clone());
    }
    sc = sc.with_signature_policy(signature_policy.clone());
    if let Some(g) = preferred_key_exchange_group {
        sc = sc.with_preferred_key_exchange_group(g);
    }
    if let Some(groups) = key_exchange_groups {
        // Fail closed on a restriction naming nothing the engine implements
        // (see `Config::key_exchange_groups`); every public `NamedGroup` is
        // implemented, so only the empty list can trip this.
        if groups.is_empty() {
            return Err(Error::HandshakeFailure);
        }
        sc = sc.with_groups(groups.iter().map(|g| g.to_wire()).collect());
    }
    if let Some(list) = cipher_suites {
        // The server's accept-set and preference order (see
        // `Config::cipher_suites`); fail closed like the client when nothing
        // usable is left, rather than widening back to the full set.
        let supported: Vec<super::super::codec::CipherSuite> =
            super::super::crypto::supported_suites()
                .iter()
                .map(|s| s.suite)
                .collect();
        sc = sc.with_cipher_suites(super::super::conn::select_offered_suites(
            &Some(list.to_vec()),
            &supported,
        )?);
    }
    sc = sc.with_client_cipher_order(!prefer_server_cipher_order);
    if let Some(t) = verification_time {
        sc = sc.with_verification_time(t.clone());
    }
    sc.key_log = key_log.clone();
    Ok(sc)
}

/// Every cipher suite the TLS 1.2 server engine can negotiate: the AEAD
/// suites.
fn tls12_server_suites() -> Vec<super::super::codec::CipherSuite> {
    super::super::conn::SUITES_12
        .iter()
        .map(|s| s.suite)
        .collect()
}

/// Whether a [`Config::cipher_suites`] restriction leaves the server a
/// TLS 1.3 suite (`None` - no restriction - always does).
pub(crate) fn restriction_allows_tls13(list: Option<&[u16]>) -> bool {
    list.is_none_or(|l| {
        super::super::crypto::supported_suites()
            .iter()
            .any(|s| l.contains(&s.suite.0))
    })
}

/// Whether a [`Config::cipher_suites`] restriction leaves the server a suite
/// the TLS 1.2 engine implements.
pub(crate) fn restriction_allows_tls12(list: Option<&[u16]>) -> bool {
    list.is_none_or(|l| tls12_server_suites().iter().any(|s| l.contains(&s.0)))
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
    let parts = cfg.parts();
    let CommonOpts {
        clock,
        min_version,
        max_version,
        identity,
        roots,
        crls,
        signature_policy,
        verification_time,
        alpn_protocols,
        record_size_limit,
        cipher_suites,
        key_exchange_groups,
        require_extended_master_secret,
        server_cert_type_preference,
        client_cert_type_preference,
        raw_public_key_spki,
        key_log,
        rng,
        signer,
        psk_modes,
        external_psks,
        certificate_verifier,
    } = parts.common;
    let ServerOpts {
        client_auth,
        prefer_server_cipher_order,
        stapled_crl,
        stapled_ocsp_response,
        ticket_key,
        ticket_lifetime,
        max_early_data_size,
        replay_window,
        expected_client_raw_public_keys,
        preferred_key_exchange_group,
    } = parts.server;
    // Inert on the TLS 1.2 engine (see the `Config` field docs): a server's
    // trust anchors for mTLS come from `client_auth`; there is no per-cert
    // extension slot for a stapled CRL, no 0-RTT, no RFC 8879 compression,
    // no ECH and no HelloRetryRequest group preference (the 1.2 engine
    // negotiates from its own fixed group list). `rng` is drawn through
    // `config_rng`, `signer` through `Connection::drive`.
    // The PSK key-exchange modes and external PSKs are TLS 1.3 mechanisms
    // (RFC 8446 §4.2.9, §4.2.11); RFC 5077 tickets have no such modes.
    let _ = (
        roots,
        stapled_crl,
        max_early_data_size,
        preferred_key_exchange_group,
        key_exchange_groups,
        rng,
        signer,
        psk_modes,
        external_psks,
    );
    let _ = replay_window;

    let _ = min_version;

    let id = identity.ok_or(Error::Config(ConfigError::MissingIdentity))?;
    let chain = id.cert_chain.clone();
    let mut sc = super::super::conn::ServerConfig12::from_key(chain, id.key.clone());
    // RFC 8446 §4.1.3 downgrade sentinel: only set it when this deployment is
    // actually TLS-1.3-capable (a version-spanning server). A pinned `max=1.2`
    // server must not, or 1.3-capable clients would abort - and neither must
    // a server whose `cipher_suites` leave it no TLS 1.3 suite.
    sc.groups = groups12(key_exchange_groups)?;
    sc = sc.with_ticket_lifetime(ticket_lifetime);
    sc = sc.with_supports_tls13(
        max_version == ProtocolVersion::TLSv1_3 && restriction_allows_tls13(cipher_suites),
    );
    sc.clock = Arc::clone(clock);
    sc.certificate_verifier = certificate_verifier.clone();
    if let Some(list) = cipher_suites {
        // The accept-set and preference order (see `Config::cipher_suites`);
        // fail closed when it names nothing this engine implements.
        sc = sc.with_cipher_suites(super::super::conn::select_offered_suites(
            &Some(list.to_vec()),
            &tls12_server_suites(),
        )?);
    }
    sc = sc.with_client_cipher_order(!prefer_server_cipher_order);
    if !alpn_protocols.is_empty() {
        sc = sc.with_alpn(alpn_protocols.to_vec());
    }
    if !crls.is_empty() {
        sc = sc.with_crls(crls.clone());
    }
    if let Some(rsl) = record_size_limit {
        sc = sc.with_record_size_limit(rsl);
    }
    if let Some(ca) = client_auth {
        sc = sc.with_client_auth(ca.roots.clone(), ca.required);
    }
    if let Some(tk) = ticket_key {
        sc = sc.with_ticket_key(*tk.as_bytes());
    }
    if let Some(ocsp) = stapled_ocsp_response {
        sc = sc.with_stapled_ocsp_response(ocsp.to_vec());
    }
    sc = sc.with_signature_policy(signature_policy.clone());
    sc = sc.with_require_ems(require_extended_master_secret);
    if let Some(t) = verification_time {
        sc = sc.with_verification_time(t.clone());
    }
    // RFC 7250 raw public keys, forwarded exactly as to the TLS 1.3 engine.
    sc = sc.with_server_cert_type_preference(server_cert_type_preference.to_vec());
    sc = sc.with_client_cert_type_preference(client_cert_type_preference.to_vec());
    if let Some(spki) = raw_public_key_spki {
        sc = sc.with_raw_public_key_spki(spki.to_vec());
    }
    for spki in expected_client_raw_public_keys {
        sc = sc.add_expected_client_raw_public_key(spki.clone());
    }
    sc.key_log = key_log.clone();
    Ok(sc)
}
