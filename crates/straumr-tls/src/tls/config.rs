//! The configurations of a client and of a server, and what both check a peer with.
//!
//! A configuration keeps what was asked of it, its policy above all, and what `build`
//! worked out from that. Connections use only the second. Whatever is changed starts from
//! the first: what was worked out for one identity has lost the suites that another needs.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub(crate) mod compile;
mod error;
mod evidence;
use super::groups::NamedGroup;
use super::identity::{Identity, ServerIdentity};
use super::keylog::KeyLog;
pub use super::limits::{CertificateMessageLimit, RecordSizeLimit};
use super::pki::CrlStore;
use super::plan::ServerPlan;
use super::policy::{ClientPolicy, Offer, PolicySetting, Resolved, ServerPolicy};
pub(crate) use super::trust::NameCheck;
use super::trust::{ClientAuth, ServerAuth, Trust};
use super::version::ProtocolVersion;
pub(crate) use super::version::Versions;
use crate::tls::SupportedCipherSuite;
use crate::x509::Time;
use compile::{ClientEngines, ServerEngines};
pub use error::{ConfigError, PlatformConflict};
pub use evidence::{
    CertificateVerification, CertificateVerifier, PeerCertificates, PeerCheckError, PeerKind,
};
pub(crate) use evidence::{PeerRole, ServerEvidence};
use straumr_crypto::rng::{EntropySource, OsRng};
use straumr_diagnostics::TlsRole;
use straumr_time::{SystemClock, WallClock};

/// What a client and a server can both be told.
#[derive(Clone)]
pub(crate) struct Common {
    pub(crate) clock: Arc<dyn WallClock>,
    pub(crate) rng: Arc<dyn EntropySource>,
    pub(crate) crls: CrlStore,
    pub(crate) verification_time: Option<Time>,
    pub(crate) record_size_limit: Option<RecordSizeLimit>,
    pub(crate) require_extended_master_secret: bool,
    pub(crate) key_log: Option<Arc<dyn KeyLog>>,
    pub(crate) certificate_verifier: Option<Arc<dyn CertificateVerifier>>,
}

impl Default for Common {
    fn default() -> Self {
        Self {
            clock: Arc::new(SystemClock),
            rng: Arc::new(OsRng),
            crls: CrlStore::new(),
            verification_time: None,
            record_size_limit: None,
            require_extended_master_secret: true,
            key_log: None,
            certificate_verifier: None,
        }
    }
}

impl Common {
    /// The rules for both roles. `private` is whether the policy is of that profile.
    fn check(&self, private: bool) -> Result<(), ConfigError> {
        if private && !self.require_extended_master_secret {
            return Err(ConfigError::NotInProfile(
                PolicySetting::ExtendedMasterSecret,
            ));
        }
        Ok(())
    }
}

/// The protocols that a server selects from, best first, each with a name that fits. It is
/// apart from the rest, which does not depend on it, so that configurations with different
/// lists can share that.
#[derive(Clone)]
pub(crate) struct AlpnList(Arc<[Vec<u8>]>);

impl AlpnList {
    fn new(protocols: Vec<Vec<u8>>) -> Result<Self, ConfigError> {
        super::codec::extension::alpn_names(&protocols)?;
        Ok(Self(protocols.into()))
    }

    #[cfg(test)]
    pub(crate) fn of(protocols: &[&[u8]]) -> Self {
        Self::new(protocols.iter().map(|name| name.to_vec()).collect()).unwrap()
    }

    pub(crate) fn as_slice(&self) -> &[Vec<u8>] {
        &self.0
    }
}

/// The selected member of a checked preference list. Each name fits
/// one u8 prefix even if the whole list would not fit in a ClientHello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AlpnName(Vec<u8>);
impl core::ops::Deref for AlpnName {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.bytes()
    }
}
impl AlpnName {
    pub(crate) fn checked(name: &[u8]) -> Option<Self> {
        (1..=usize::from(u8::MAX))
            .contains(&name.len())
            .then(|| Self(name.to_vec()))
    }
    /// RFC 9113 §9.2.2 requires support for the baseline, even when
    /// another suite or group wins. Server configurations do not guarantee
    /// that support, so selection skips names that require it.
    pub(crate) fn requires_http2_baseline(name: &[u8], version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_2 && name == crate::ALPN_H2
    }

    /// Check either the compiled offer or the ClientHello that was sent, once TLS 1.2 is chosen.
    pub(crate) fn check_http2_baseline(
        mut groups: impl Iterator<Item = NamedGroup>,
        mut suites: impl Iterator<Item = SupportedCipherSuite>,
    ) -> Result<(), ConfigError> {
        let missing_p256 = !groups.any(|g| g == NamedGroup::Secp256r1);
        let baseline = SupportedCipherSuite::EcdheRsaAes128GcmSha256;
        let missing_suite = !suites.any(|s| s == baseline);
        if missing_p256 || missing_suite {
            return Err(ConfigError::Http2Baseline {
                missing_p256,
                missing_suite,
            });
        }
        Ok(())
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}
impl AlpnList {
    pub(crate) fn select(&self, mut accept: impl FnMut(&Vec<u8>) -> bool) -> Option<AlpnName> {
        self.0
            .iter()
            .find(|name| accept(name))
            .cloned()
            .map(AlpnName)
    }
}

#[derive(Clone, Default)]
pub(crate) struct AlpnOffer {
    names: Arc<[Vec<u8>]>,
    encoded: Option<Arc<super::codec::RawExtension>>,
}
impl AlpnOffer {
    fn new(names: Arc<[Vec<u8>]>) -> Result<Self, ConfigError> {
        let encoded = super::codec::extension::alpn_offer(&names)?.map(Arc::new);
        Ok(Self { names, encoded })
    }
    pub(crate) fn contains(&self, name: &AlpnName) -> bool {
        self.names.contains(&name.0)
    }
    pub(crate) fn names(&self) -> &[Vec<u8>] {
        &self.names
    }
    pub(crate) fn extension(&self) -> Option<super::codec::RawExtension> {
        self.encoded.as_deref().cloned()
    }
    #[cfg(test)]
    pub(crate) fn of(names: &[&[u8]]) -> Self {
        Self::new(names.iter().map(|n| n.to_vec()).collect()).unwrap()
    }
}

/// What a client was asked to be, but for whom it trusts.
#[derive(Clone)]
pub(crate) struct ClientSettings {
    pub(crate) policy: ClientPolicy,
    pub(crate) common: Common,
    pub(crate) alpn_protocols: Arc<[Vec<u8>]>,
    pub(crate) identity: Option<Identity>,
    pub(crate) request_stapled_crl: bool,
    pub(crate) certificate_message: CertificateMessageLimit,
}

impl ClientSettings {
    /// What comes of it, or why nothing can. `None` is the built-in verification with roots
    /// that are still to come, which goes with everything.
    fn resolve(&self, trust: Option<&Trust>) -> Result<(Resolved<Offer>, AlpnOffer), ConfigError> {
        let private = self.policy.is_private();
        let resolved = self.policy.resolve(self.identity.as_ref())?;
        self.common.check(private)?;
        // A server names one of its list, a client all of them.
        let alpn = AlpnOffer::new(std::sync::Arc::clone(&self.alpn_protocols))?;
        if let Some(trust) = trust {
            self.check_trust(trust.auth(), private, &resolved)?;
        }
        Self::check_alpn(&resolved.plan, &alpn)?;
        Ok((resolved, alpn))
    }

    fn check_alpn(plan: &Offer, alpn: &AlpnOffer) -> Result<(), ConfigError> {
        if plan.versions != Versions::Tls13
            && alpn
                .names()
                .iter()
                .any(|name| AlpnName::requires_http2_baseline(name, ProtocolVersion::TLSv1_2))
        {
            AlpnName::check_http2_baseline(
                plan.groups.iter().copied(),
                plan.cipher_suites.iter().copied(),
            )?;
        }
        Ok(())
    }

    /// Trust is chosen apart from the algorithms, and not every choice can enforce them.
    fn check_trust(
        &self,
        auth: &ServerAuth,
        private: bool,
        resolved: &Resolved<Offer>,
    ) -> Result<(), ConfigError> {
        if private {
            let unchecked = match auth {
                ServerAuth::Dangerous => Some(PolicySetting::UncheckedCertificates),
                ServerAuth::Builtin { names, .. } | ServerAuth::Platform { names, .. } => {
                    (*names == NameCheck::Exempt).then_some(PolicySetting::UncheckedNames)
                }
            };
            if let Some(setting) = unchecked {
                return Err(ConfigError::NotInProfile(setting));
            }
        }
        if matches!(auth, ServerAuth::Dangerous) && !self.common.crls.is_empty() {
            return Err(ConfigError::CrlsWithUncheckedTrust);
        }
        let ServerAuth::Platform { verifier, .. } = auth else {
            return Ok(());
        };
        let common = &self.common;
        use PlatformConflict as Conflict;
        let conflict = if common.certificate_verifier.is_some() {
            Conflict::AdditionalVerifier
        } else if !common.crls.is_empty() {
            Conflict::Crls
        } else if common.verification_time.is_some() {
            Conflict::VerificationTime
        } else if !resolved.rules.signatures().has_public_chains() {
            Conflict::ChainSignatures
        } else if resolved.rules.issuers().rule(None).restricts() && !verifier.tells_the_path() {
            Conflict::IssuerPathUnavailable
        } else if self.request_stapled_crl && resolved.plan.versions != Versions::Tls12 {
            Conflict::Tls13StapledCrl
        } else {
            return Ok(());
        };
        Err(ConfigError::PlatformVerifierConflict(conflict))
    }
}

/// What a server was asked to be.
#[derive(Clone)]
pub(crate) struct ServerSettings {
    pub(crate) policy: ServerPolicy,
    pub(crate) common: Common,
    pub(crate) identity: ServerIdentity,
    pub(crate) client_auth: Option<ClientAuth>,
    /// What a TLS 1.3 server staples on each certificate of its chain besides
    /// that, for tests of clients: this server staples on the leaf alone.
    #[cfg(test)]
    pub(crate) chain_ocsp_responses: Vec<Option<Vec<u8>>>,
    /// Staples whatever it was given, for tests of clients.
    #[cfg(test)]
    unchecked_staples: bool,
}

impl ServerSettings {
    fn resolve(
        &self,
        protocols: Vec<Vec<u8>>,
    ) -> Result<(Resolved<ServerPlan>, AlpnList), ConfigError> {
        let resolved = self.policy.resolve(self.identity.identity())?;
        self.common.check(self.policy.is_private())?;
        if self.client_auth.is_none()
            && (self.common.certificate_verifier.is_some() || !self.common.crls.is_empty())
        {
            return Err(ConfigError::ClientAuthRequired);
        }
        let alpn = AlpnList::new(protocols)?;
        self.check_staples(resolved.plan.versions)?;
        Ok((resolved, alpn))
    }

    /// The clients that ask would refuse the server over a staple that they cannot read.
    /// Whether each can be read by itself, and fits a message at all, was settled when the
    /// identity was given it.
    fn check_staples(&self, versions: Versions) -> Result<(), ConfigError> {
        #[cfg(test)]
        if self.unchecked_staples {
            return Ok(());
        }
        let (ocsp, crl) = (self.identity.ocsp_response(), self.identity.crl());
        match versions {
            // The response has a message of its own, and the CRL is not sent.
            Versions::Tls12 => Ok(()),
            Versions::Tls13 | Versions::Both => super::codec::extension::check_staples(ocsp, crl),
        }
    }
}

/// How a client connects, from [`ClientConfig::builder`]. It is cheap to clone, and one
/// serves any number of connections.
#[derive(Clone)]
pub struct ClientConfig {
    pub(crate) settings: Arc<ClientSettings>,
    pub(crate) trust: Trust,
    pub(crate) server_name: Option<super::ReferenceName>,
    pub(crate) engines: Arc<ClientEngines>,
}

/// How a server answers, from [`ServerConfig::builder`]. It is cheap to clone, and one
/// serves any number of connections.
#[derive(Clone)]
pub struct ServerConfig {
    pub(crate) settings: Arc<ServerSettings>,
    pub(crate) alpn: AlpnList,
    pub(crate) engines: Arc<ServerEngines>,
}

impl Common {
    /// A key log that was left in gives the traffic away and changes nothing else that
    /// anybody would notice.
    fn report_key_log(&self, role: TlsRole) {
        if self.key_log.is_some() {
            straumr_diagnostics::report!(straumr_diagnostics::Event::TlsKeyLogEnabled { role });
        }
    }
}

impl core::fmt::Debug for Common {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Self {
            clock: _,
            rng: _,
            crls,
            verification_time,
            record_size_limit,
            require_extended_master_secret,
            key_log,
            certificate_verifier,
        } = self;
        f.debug_struct("Common")
            .field("clock", &"configured")
            .field("rng", &"configured")
            .field("crls", &!crls.is_empty())
            .field("verification_time", &verification_time.is_some())
            .field("record_size_limit", &record_size_limit.is_some())
            .field(
                "require_extended_master_secret",
                require_extended_master_secret,
            )
            .field("key_log", &key_log.is_some())
            .field("certificate_verifier", &certificate_verifier.is_some())
            .finish()
    }
}

impl core::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let ClientSettings {
            policy,
            common,
            alpn_protocols,
            identity,
            request_stapled_crl,
            certificate_message,
        } = self.settings.as_ref();
        f.debug_struct("ClientConfig")
            .field("common", common)
            .field("alpn_protocols", &!alpn_protocols.is_empty())
            .field("private_policy", &policy.is_private())
            .field("server_name", &self.server_name.is_some())
            .field("identity", &identity.is_some())
            .field("trust", &self.trust)
            .field("request_stapled_crl", request_stapled_crl)
            .field("max_certificate_message", &certificate_message.bytes())
            .finish()
    }
}

impl core::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let ServerSettings {
            policy,
            common,
            identity,
            client_auth,
            #[cfg(test)]
                chain_ocsp_responses: _,
            #[cfg(test)]
                unchecked_staples: _,
        } = self.settings.as_ref();
        f.debug_struct("ServerConfig")
            .field("common", common)
            .field("alpn_protocols", &!self.alpn_protocols().is_empty())
            .field("private_policy", &policy.is_private())
            .field("identity", &true)
            .field("client_auth", &client_auth.is_some())
            .field("stapled_crl", &identity.crl().is_some())
            .field("stapled_ocsp_response", &identity.ocsp_response().is_some())
            .finish()
    }
}

impl ClientConfig {
    /// Whether this configuration exports traffic secrets to a key log.
    pub fn logs_keys(&self) -> bool {
        self.settings.common.key_log.is_some()
    }

    /// A client that permits what `policy` does and decides about servers as `trust` says.
    /// The policy stays, here and in what [`to_builder`](Self::to_builder) makes of the
    /// result.
    pub fn builder(policy: ClientPolicy, trust: Trust) -> ClientConfigBuilder {
        Self::builder_without_trust(policy).trust(trust)
    }

    /// A builder that can be [checked](ClientConfigBuilder::check) and not built, for
    /// settings that are known before the roots are. Loading those can take time or fail.
    ///
    /// ```
    /// use straumr_tls::tls::{ClientConfig, ClientPolicy, ConfigError, PolicySetting};
    /// let settings = ClientConfig::builder_without_trust(ClientPolicy::private());
    /// settings.check()?;
    /// let refused = settings.require_extended_master_secret(false).check();
    /// let setting = PolicySetting::ExtendedMasterSecret;
    /// assert_eq!(refused, Err(ConfigError::NotInProfile(setting)));
    /// # Ok::<(), ConfigError>(())
    /// ```
    ///
    /// ```compile_fail,E0599
    /// # use straumr_tls::tls::{ClientConfig, ClientPolicy};
    /// ClientConfig::builder_without_trust(ClientPolicy::public()).build();
    /// ```
    pub fn builder_without_trust(policy: ClientPolicy) -> ClientConfigBuilder<NoTrustYet> {
        ClientConfigBuilder {
            settings: ClientSettings {
                policy,
                common: Common::default(),
                alpn_protocols: Arc::default(),
                identity: None,
                request_stapled_crl: false,
                certificate_message: CertificateMessageLimit::DEFAULT,
            },
            trust: NoTrustYet(()),
            server_name: None,
            pending_name: None,
        }
    }

    /// A builder starting from this configuration, to change some settings
    /// and [`build`](ClientConfigBuilder::build) a new one; this one is unchanged.
    pub fn to_builder(&self) -> ClientConfigBuilder {
        ClientConfigBuilder {
            settings: (*self.settings).clone(),
            trust: self.trust.clone(),
            server_name: self.server_name.clone(),
            pending_name: None,
        }
    }

    /// How it decides about servers.
    pub fn trust(&self) -> &Trust {
        &self.trust
    }

    /// The reference identity used for this connection, if one was configured.
    pub fn server_name(&self) -> Option<&super::ReferenceName> {
        self.server_name.as_ref()
    }

    /// The same configuration for a server with another name. Only DNS names are sent as
    /// SNI.
    pub fn with_server_name(&self, name: super::ReferenceName) -> Self {
        let mut named = self.clone();
        named.server_name = Some(name);
        named
    }

    /// Offer another ALPN list with the same compiled policy and identity.
    /// The list must fit the hello and meet the same HTTP/2 rules as at build time.
    /// A variant keeps the existing key log without announcing it again.
    pub fn with_alpn(&self, protocols: Vec<Vec<u8>>) -> Result<Self, ConfigError> {
        if self.alpn_protocols() == protocols.as_slice() {
            return Ok(self.clone());
        }
        let names: Arc<[Vec<u8>]> = protocols.into();
        let alpn = AlpnOffer::new(Arc::clone(&names))?;
        ClientSettings::check_alpn(self.offer(), &alpn)?;
        let mut variant = self.clone();
        Arc::make_mut(&mut variant.settings).alpn_protocols = names;
        let engines = Arc::make_mut(&mut variant.engines);
        Arc::make_mut(&mut engines.common).alpn_protocols = alpn;
        Ok(variant)
    }

    /// Apply driver overrides to a factory's configuration. Each absent override
    /// keeps the factory's setting. These settings leave the offer, identity,
    /// trust and key log intact. The private profile still requires EMS.
    pub fn with_runtime(
        mut self,
        require_extended_master_secret: Option<bool>,
        entropy: Option<Arc<dyn EntropySource>>,
        clock: Option<Arc<dyn WallClock>>,
    ) -> Result<Self, ConfigError> {
        let settings = Arc::make_mut(&mut self.settings);
        let common = &mut settings.common;
        if let Some(required) = require_extended_master_secret {
            common.require_extended_master_secret = required;
        }
        if let Some(source) = entropy {
            common.rng = source;
        }
        if let Some(clock) = clock {
            common.clock = clock;
        }
        common.check(settings.policy.is_private())?;
        let engines = Arc::make_mut(&mut self.engines);
        engines.rng = Arc::clone(&common.rng);
        let core = &mut Arc::make_mut(&mut engines.common).core;
        *core = super::opts::EngineCommon::new(common, core.rules.clone());
        Ok(self)
    }

    /// What the first hello of a connection offers. An identity can make this less than what
    /// [`ClientPolicy::offer`] says: with a [`SigningKey::External`](super::SigningKey::External)
    /// or any [`HandshakeSigner`](super::HandshakeSigner) TLS 1.2 is off.
    pub fn offer(&self) -> &Offer {
        &self.engines.plan
    }

    /// Fails with [`ConfigError::ManualSigner`] if somebody has to answer
    /// [`Connection::signature_request`](super::Connection::signature_request) by hand as soon
    /// as a server asks for a certificate. A [`TlsStream`](crate::TlsStream) does not, so
    /// whoever dials for one asks this first.
    pub fn check_automatic_signing(&self) -> Result<(), ConfigError> {
        match &self.settings.identity {
            Some(identity) => identity.check_automatic(),
            None => Ok(()),
        }
    }

    /// What the built-in verification checks a server against. `None` where it
    /// does not judge servers: under
    /// [`Trust::platform_verifier`] and
    /// [`Trust::dangerously_accept_invalid_certificates`].
    ///
    /// The policy holds no time and no name. A pinned
    /// [`ClientConfigBuilder::verification_time`], a hostname exemption and an
    /// additional [`CertificateVerifier`] stay with the configuration.
    pub fn server_policy(&self) -> Option<super::CertificatePolicy> {
        let common = &self.engines.common;
        common
            .verification
            .roots()
            .map(|roots| common.policy_over(roots))
    }

    /// The ALPN protocols offered, in preference order.
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.settings.alpn_protocols
    }

    /// Where its randomness comes from.
    pub fn entropy_source(&self) -> &Arc<dyn EntropySource> {
        &self.engines.rng
    }

    /// Whether a TLS 1.2 server must negotiate Extended Master Secret; see
    /// [`ClientConfigBuilder::require_extended_master_secret`].
    pub fn requires_extended_master_secret(&self) -> bool {
        self.settings.common.require_extended_master_secret
    }
}

impl ServerConfig {
    /// Whether this configuration exports traffic secrets to a key log.
    pub fn logs_keys(&self) -> bool {
        self.settings.common.key_log.is_some()
    }

    /// Versions enabled for this identity, newest first.
    pub fn versions(&self) -> &[ProtocolVersion] {
        self.engines.plan.versions.each()
    }

    /// Key exchange groups in server preference order.
    pub fn key_exchange_groups(&self) -> &[NamedGroup] {
        &self.engines.plan.groups
    }

    /// Suites permitted by the policy and the server signing key.
    pub fn cipher_suites(&self) -> impl Iterator<Item = SupportedCipherSuite> + '_ {
        self.engines.plan.suites.iter().map(|suite| suite.id)
    }

    /// Whether TLS 1.2 clients must negotiate Extended Master Secret.
    pub fn requires_extended_master_secret(&self) -> bool {
        self.settings.common.require_extended_master_secret
    }

    /// A server that permits what `policy` does, is `identity` and asks for no client
    /// certificates. An [`Identity`] will do, or a [`ServerIdentity`] with something stapled. The policy stays, here and in what
    /// [`to_builder`](Self::to_builder) makes of the result.
    pub fn builder(
        policy: ServerPolicy,
        identity: impl Into<ServerIdentity>,
    ) -> ServerConfigBuilder {
        ServerConfigBuilder {
            settings: ServerSettings {
                policy,
                common: Common::default(),
                identity: identity.into(),
                client_auth: None,
                #[cfg(test)]
                chain_ocsp_responses: Vec::new(),
                #[cfg(test)]
                unchecked_staples: false,
            },
            alpn_protocols: Vec::new(),
        }
    }

    /// A builder starting from this configuration, to change some settings
    /// and [`build`](ServerConfigBuilder::build) a new one; this one is unchanged.
    pub fn to_builder(&self) -> ServerConfigBuilder {
        ServerConfigBuilder {
            settings: (*self.settings).clone(),
            alpn_protocols: self.alpn_protocols().to_vec(),
        }
    }

    /// The same configuration with other [ALPN protocols](ServerConfigBuilder::alpn), for a
    /// listener that speaks something else. The two share everything but the list. Nothing is
    /// built, so a key log is not reported again either. It fails with [`ConfigError::AlpnName`] alone.
    pub fn with_alpn(&self, protocols: Vec<Vec<u8>>) -> Result<Self, ConfigError> {
        Ok(Self {
            alpn: AlpnList::new(protocols)?,
            ..self.clone()
        })
    }

    /// The configured request for client certificates, including its message limit.
    pub fn client_auth(&self) -> Option<&ClientAuth> {
        self.settings.client_auth.as_ref()
    }

    /// What client certificates are checked against, or `None` without
    /// [`ServerConfigBuilder::client_auth`]. It holds no time, and an additional
    /// [`CertificateVerifier`] stays with the configuration.
    pub fn client_policy(&self) -> Option<super::CertificatePolicy> {
        let common = &self.engines.common;
        let auth = common.client_auth.as_ref()?;
        Some(common.policy_over(&auth.roots))
    }

    /// Who the server is, with what it staples.
    pub fn identity(&self) -> &ServerIdentity {
        &self.settings.identity
    }

    /// Fails with [`ConfigError::ManualSigner`] if somebody has to answer
    /// [`Connection::signature_request`](super::Connection::signature_request) by hand in
    /// every TLS 1.3 handshake. A [`TlsStream`](crate::TlsStream) does not, so whoever
    /// accepts for one asks this first.
    pub fn check_automatic_signing(&self) -> Result<(), ConfigError> {
        self.settings.identity.identity().check_automatic()
    }

    /// The configured ALPN protocols, in preference order. An empty list
    /// disables ALPN. TLS 1.2 skips `h2` during selection.
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        self.alpn.as_slice()
    }

    /// The clock that the certificates of clients are checked by.
    pub fn clock(&self) -> &Arc<dyn WallClock> {
        &self.settings.common.clock
    }

    /// Where its randomness comes from.
    pub fn entropy_source(&self) -> &Arc<dyn EntropySource> {
        &self.engines.rng
    }
}

/// Sets what a [`ClientConfig`] is made of. The algorithms are those of the policy.
///
/// Whom it trusts is one value, a [`Trust`], given to [`ClientConfig::builder`]. A `T` other
/// than that is a builder [without it](ClientConfig::builder_without_trust).
pub struct ClientConfigBuilder<T = Trust> {
    pub(crate) settings: ClientSettings,
    trust: T,
    server_name: Option<super::ReferenceName>,
    // Only a new name needs parsing. One from a configuration is valid.
    pending_name: Option<String>,
}

/// In the place of the [`Trust`] of a [`ClientConfigBuilder`] that was not given one.
#[derive(Clone, Copy, Debug)]
pub struct NoTrustYet(());

/// Sets what a [`ServerConfig`] is made of.
pub struct ServerConfigBuilder {
    pub(crate) settings: ServerSettings,
    pub(crate) alpn_protocols: Vec<Vec<u8>>,
}

/// The settings of [`Common`] for a builder.
macro_rules! common_settings {
    ($builder:ident $(<$trust:ident>)?, $policy:ident) => {
        impl $(<$trust>)? $builder $(<$trust>)? {
            /// Supplies the clock certificates are checked by. A platform verifier may
            /// apply a time policy of its own.
            pub fn clock(mut self, clock: Arc<dyn WallClock>) -> Self {
                self.settings.common.clock = clock;
                self
            }

            /// Draws all randomness, for keys, randoms and signature salts, from `source`
            /// (e.g. a TPM/HSM RNG) instead of the system's
            /// [`OsRng`][straumr_crypto::rng::OsRng]. See [`EntropySource`].
            pub fn rng(mut self, source: Arc<dyn EntropySource>) -> Self {
                self.settings.common.rng = source;
                self
            }

            /// Installs CRLs, consulted when the peer's chain is validated.
            /// A nonempty store requires built-in chain verification, even when
            /// an additional verifier is installed.
            pub fn crls(mut self, store: CrlStore) -> Self {
                self.settings.common.crls = store;
                self
            }

            /// Pins certificate and revocation checks to this instant.
            pub fn verification_time(mut self, t: Time) -> Self {
                self.settings.common.verification_time = Some(t);
                self
            }

            /// `record_size_limit` (RFC 8449) advertised on the wire.
            pub fn record_size_limit(mut self, n: RecordSizeLimit) -> Self {
                self.settings.common.record_size_limit = Some(n);
                self
            }

            /// RFC 7627 §5.3 - require the TLS 1.2 peer to negotiate Extended
            /// Master Secret. Default is `true`; flip to `false` only to
            /// interoperate with peers that predate RFC 7627 (most modern
            /// stacks already mandate EMS). Without EMS, keying material exporters
            /// are disabled. The private profile cannot do without it:
            /// [`ConfigError::NotInProfile`].
            pub fn require_extended_master_secret(mut self, required: bool) -> Self {
                self.settings.common.require_extended_master_secret = required;
                self
            }

            /// Registers a [`KeyLog`] sink for the TLS 1.2 master secret or the
            /// TLS 1.3 handshake, initial application and exporter secrets.
            /// Key updates do not produce entries. [`super::WriterKeyLog`] writes
            /// NSS `SSLKEYLOGFILE` lines on a best-effort basis.
            ///
            /// Every `build` with one reports the event `TlsKeyLogEnabled` of
            /// `straumr-diagnostics`, so that one that was left in is noticed.
            pub fn key_log(mut self, sink: Arc<dyn KeyLog>) -> Self {
                self.settings.common.key_log = Some(sink);
                self
            }

            /// Installs a [`CertificateVerifier`] that can refuse the peer's
            /// certificate with an alert of its choosing, after the built-in checks
            /// passed.
            pub fn certificate_verifier(mut self, verifier: Arc<dyn CertificateVerifier>) -> Self {
                self.settings.common.certificate_verifier = Some(verifier);
                self
            }

            /// Another policy, to start from what a test's helper made.
            #[cfg(test)]
            pub(crate) fn policy(mut self, change: impl FnOnce($policy) -> $policy) -> Self {
                self.settings.policy = change(self.settings.policy);
                self
            }
        }
    };
}

common_settings!(ClientConfigBuilder<T>, ClientPolicy);
common_settings!(ServerConfigBuilder, ServerPolicy);

impl<T> ClientConfigBuilder<T> {
    /// Decide about servers as `trust` says, in place of an earlier one as a whole.
    pub fn trust(self, trust: Trust) -> ClientConfigBuilder {
        ClientConfigBuilder {
            settings: self.settings,
            trust,
            server_name: self.server_name,
            pending_name: self.pending_name,
        }
    }
    /// Set the DNS name or unbracketed IP address to verify against the
    /// server certificate. Only DNS names are sent as SNI. A configuration that verifies
    /// can be built without one, to be named by
    /// [`with_server_name`](ClientConfig::with_server_name) later, but not used. An empty
    /// name fails at build time with [`ConfigError::InvalidServerName`].
    pub fn server_name(mut self, name: impl Into<String>) -> Self {
        self.pending_name = Some(name.into());
        self
    }
    /// Use an already validated peer name, replacing any pending textual name.
    pub fn reference_name(mut self, name: super::ReferenceName) -> Self {
        self.pending_name = None;
        self.server_name = Some(name);
        self
    }
    /// The ALPN protocols to offer, best first. Each name takes 1 to 255 bytes.
    /// The offer can take 49151 bytes including a length byte per name. With `h2` see
    /// [`ConfigError::Http2Baseline`].
    pub fn alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.settings.alpn_protocols = protocols.into();
        self
    }
    /// Authenticate as `identity` if a server asks for a certificate, in place of an
    /// earlier one.
    ///
    /// A version in which the policy does not let it sign is not offered. That is TLS 1.2
    /// with a [`SigningKey::External`](super::SigningKey::External) or any
    /// [`HandshakeSigner`](super::HandshakeSigner), a local one included.
    ///
    /// In TLS 1.2 it is sent only if the server listed the algorithms that its
    /// certificates are signed with (RFC 5246 section 7.4.4).
    pub fn identity(mut self, identity: Identity) -> Self {
        self.settings.identity = Some(identity);
        self
    }
    /// Ask a TLS 1.3 server to staple a CRL to its certificate, off
    /// by default. The extension is this crate's own, so only a server of this
    /// crate with a [`stapled_crl`](ServerIdentity::stapled_crl) answers. TLS 1.2 has
    /// no place for it.
    ///
    /// This is a request and no more: a server that sends none is accepted. The
    /// built-in verification counts one that is sent beside
    /// [`crls`](Self::crls), and refuses a server that passes every other check
    /// but sends one that cannot be read, with
    /// [`CertificateReason::StapledCrl`](super::CertificateReason::StapledCrl).
    pub fn request_stapled_crl(mut self, request: bool) -> Self {
        self.settings.request_stapled_crl = request;
        self
    }

    /// How long the Certificate message of a server may be, [128 KiB unless it is
    /// set](CertificateMessageLimit::DEFAULT). It holds the whole chain, and in TLS 1.3 also the
    /// OCSP responses of the certificates and a stapled CRL, so a chain of large post-quantum
    /// certificates can need more.
    ///
    /// A longer one ends the handshake with
    /// [`TlsLimit::CertificateMessage`](super::TlsLimit::CertificateMessage) as soon as the
    /// server has said how long it is. The [limits](super::PathLimit) on the certificates
    /// themselves stay as they are. For the clients of a server see
    /// [`ClientAuth::max_certificate_message`].
    pub fn max_certificate_message(mut self, limit: CertificateMessageLimit) -> Self {
        self.settings.certificate_message = limit;
        self
    }

    fn name(&self) -> Result<Option<super::ReferenceName>, ConfigError> {
        let Some(name) = &self.pending_name else {
            return Ok(self.server_name.clone());
        };
        let name = super::ReferenceName::parse(name).map_err(ConfigError::InvalidServerName)?;
        Ok(Some(name))
    }
}

impl ClientConfigBuilder<NoTrustYet> {
    /// Whether [`build`](ClientConfigBuilder::build) would take these settings beside
    /// [roots](Trust::roots). Other trust can conflict with some of them.
    pub fn check(&self) -> Result<(), ConfigError> {
        self.name()?;
        self.settings.resolve(None).map(drop)
    }
}

impl ClientConfigBuilder {
    /// Whether [`build`](Self::build) would take these settings.
    pub fn check(&self) -> Result<(), ConfigError> {
        self.name()?;
        self.settings.resolve(Some(&self.trust)).map(drop)
    }

    /// Works out what a client with these settings does, or says why it cannot be.
    pub fn build(self) -> Result<ClientConfig, ConfigError> {
        let server_name = self.name()?;
        let resolved = self.settings.resolve(Some(&self.trust))?;
        let engines = ClientEngines::new(&self.settings, self.trust.auth(), resolved);
        self.settings.common.report_key_log(TlsRole::Client);
        Ok(ClientConfig {
            settings: Arc::new(self.settings),
            trust: self.trust,
            server_name,
            engines: Arc::new(engines),
        })
    }
}

impl ServerConfigBuilder {
    /// A deliberately malformed peer for tests of the receiving client.
    #[cfg(test)]
    pub(crate) fn with_unchecked_crl(mut self, crl: Option<Vec<u8>>) -> Self {
        self.settings.unchecked_staples = true;
        self.settings.identity.staple_unchecked(crl);
        self
    }
    /// Be `identity` instead, with what that staples and nothing of what the one before did.
    ///
    /// The policy as it was given decides anew what the server can do: after an RSA
    /// identity one with ECDSA has its suites again.
    pub fn identity(mut self, identity: impl Into<ServerIdentity>) -> Self {
        self.settings.identity = identity.into();
        self
    }
    /// The ALPN protocols to select from, best first. An empty list disables
    /// ALPN. With a nonempty list, a client offering ALPN must offer at least
    /// one protocol that the server can select.
    ///
    /// `h2` is never chosen in TLS 1.2. There a client that offers nothing else of the list
    /// is refused as well.
    pub fn alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = protocols;
        self
    }
    /// Asks clients for a certificate. Required when configuring a verifier or CRLs.
    pub fn client_auth(mut self, auth: ClientAuth) -> Self {
        self.settings.client_auth = Some(auth);
        self
    }
    /// Stops requesting client certificates and removes the associated verifier and CRLs.
    /// The configured clock is retained.
    pub fn without_client_auth(mut self) -> Self {
        self.settings.client_auth = None;
        self.settings.common.certificate_verifier = None;
        self.settings.common.crls = CrlStore::new();
        self
    }

    /// Changes what is stapled.
    #[cfg(test)]
    pub(crate) fn staple(
        mut self,
        change: impl FnOnce(ServerIdentity) -> Result<ServerIdentity, ConfigError>,
    ) -> Self {
        self.settings.identity = change(self.settings.identity).unwrap();
        self
    }

    /// Works out what a server with these settings does, or says why it cannot be.
    pub fn build(self) -> Result<ServerConfig, ConfigError> {
        let (resolved, alpn) = self.settings.resolve(self.alpn_protocols)?;
        let engines = ServerEngines::new(&self.settings, resolved);
        self.settings.common.report_key_log(TlsRole::Server);
        Ok(ServerConfig {
            settings: Arc::new(self.settings),
            alpn,
            engines: Arc::new(engines),
        })
    }
}

#[test]
fn unchecked_trust_refuses_local_revocation_lists() {
    use crate::x509::{CertSigner, CrlBuilder, DistinguishedName};

    let builder = || {
        ClientConfig::builder(
            ClientPolicy::public(),
            Trust::dangerously_accept_invalid_certificates(),
        )
    };
    assert!(builder().crls(CrlStore::new()).build().is_ok());
    let key = crate::test_util::rsa_test_key_a();
    let issuer = DistinguishedName::common_name("unchecked");
    let list = CrlBuilder::new(
        &issuer,
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap()
    .sign(&CertSigner::Rsa(&key))
    .unwrap();
    let mut lists = CrlStore::new();
    lists.add(list).unwrap();
    let settings = builder().crls(lists);
    assert_eq!(settings.check(), Err(ConfigError::CrlsWithUncheckedTrust));
    assert_eq!(
        settings.build().err(),
        Some(ConfigError::CrlsWithUncheckedTrust)
    );
}

#[test]
fn runtime_variants_keep_builder_and_engine_in_agreement() {
    let build = |policy| {
        ClientConfig::builder(policy, Trust::in_a_stranger())
            .build()
            .unwrap()
    };
    let private = build(ClientPolicy::private());
    assert_eq!(
        private.with_runtime(Some(false), None, None).err(),
        Some(ConfigError::NotInProfile(
            PolicySetting::ExtendedMasterSecret
        ))
    );
    let base = build(ClientPolicy::public());
    let clock: Arc<dyn WallClock> = Arc::new(SystemClock);
    let rng: Arc<dyn EntropySource> = Arc::new(OsRng);
    let variant = base
        .clone()
        .with_runtime(
            Some(false),
            Some(Arc::clone(&rng)),
            Some(Arc::clone(&clock)),
        )
        .unwrap();
    assert!(Arc::ptr_eq(&base.engines.plan, &variant.engines.plan));
    for config in [variant.clone(), variant.to_builder().build().unwrap()] {
        assert!(!config.engines.common.core.require_extended_master_secret);
        assert!(Arc::ptr_eq(&clock, &config.engines.common.core.clock));
        assert!(Arc::ptr_eq(&rng, config.entropy_source()));
    }
    assert!(base.engines.common.core.require_extended_master_secret);
}
