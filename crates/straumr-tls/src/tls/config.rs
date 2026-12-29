//! The configurations of a client and of a server, and what both check a peer with.
//!
//! A configuration keeps what was asked of it, its policy above all, and what `build`
//! worked out from that. Connections use only the second. Whatever is changed starts from
//! the first: what was worked out for one identity has lost the suites that another needs.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::connection::translate::{ClientEngines, ServerEngines};
use super::groups::NamedGroup;
use super::identity::{Identity, ServerIdentity};
use super::keylog::KeyLog;
use super::pki::CrlStore;
use super::plan::ServerPlan;
use super::policy::{ClientPolicy, Offer, PolicySetting, Resolved, ServerPolicy};
pub(crate) use super::trust::NameCheck;
use super::trust::{ClientAuth, ServerAuth, Trust};
use super::version::ProtocolVersion;
use crate::tls::SupportedCipherSuite;
use crate::x509::Time;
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

/// What a client was asked to be, but for whom it trusts.
#[derive(Clone)]
pub(crate) struct ClientSettings {
    pub(crate) policy: ClientPolicy,
    pub(crate) common: Common,
    pub(crate) alpn_protocols: Vec<Vec<u8>>,
    pub(crate) identity: Option<Identity>,
    pub(crate) request_stapled_crl: bool,
    pub(crate) certificate_message: CertificateMessageLimit,
}

impl ClientSettings {
    /// What comes of it, or why nothing can. `None` is the built-in verification with roots
    /// that are still to come, which goes with everything.
    fn resolve(&self, trust: Option<&Trust>) -> Result<Resolved<Offer>, ConfigError> {
        let private = self.policy.is_private();
        let resolved = self.policy.resolve(self.identity.as_ref())?;
        self.common.check(private)?;
        // A server names one of its list, a client all of them.
        super::codec::extension::alpn_offer(&self.alpn_protocols)?;
        if let Some(trust) = trust {
            self.check_trust(trust.auth(), private, &resolved)?;
        }
        let plan = &resolved.plan;
        let old = plan.versions != Versions::Tls13;
        let missing_p256 = !plan.groups.contains(&NamedGroup::Secp256r1);
        let missing_suite = !plan
            .cipher_suites
            .contains(&SupportedCipherSuite::EcdheRsaAes128GcmSha256);
        if old && (missing_p256 || missing_suite) && self.alpn_protocols.iter().any(|p| p == H2) {
            return Err(ConfigError::Http2Baseline {
                missing_p256,
                missing_suite,
            });
        }
        Ok(resolved)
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
        } else if !resolved.signatures.has_public_chains() {
            Conflict::ChainSignatures
        } else if resolved.issuers.restricts() && !verifier.tells_the_path() {
            Conflict::IssuerPathUnavailable
        } else if self.request_stapled_crl && resolved.plan.versions != Versions::Tls12 {
            Conflict::Tls13StapledCrl
        } else {
            return Ok(());
        };
        Err(ConfigError::PlatformVerifierConflict(conflict))
    }
}

pub(crate) use crate::ALPN_H2 as H2;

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
    pub(crate) unchecked_staples: bool,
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
                alpn_protocols: Vec::new(),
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

/// A caller-supplied peer-certificate check, installed via
/// `certificate_verifier` of the builders. A client asks it about every server, after the
/// built-in verification or in place of it where that is off. A server asks it about the
/// clients that [`ServerConfigBuilder::client_auth`] accepted. It is not asked if there is no
/// certificate.
///
/// Either answer but `Ok` ends the handshake, and the peer receives a fatal
/// alert once the caller flushes the output. [`VerifierError::Refused`] becomes
/// [`Error::Certificate`](super::Error::Certificate) with the reason and the
/// alert the verifier gave. [`VerifierError::Unavailable`] becomes
/// [`Error::VerifierUnavailable`](super::Error::VerifierUnavailable) and
/// `internal_error`, and so does a refusal that chose `internal_error` itself.
/// A closure code (0 or 90) cannot signal a refusal, and is sent as
/// `internal_error` too, but it stays a refusal.
///
/// The verifier can only reject: a chain the built-in verification refused
/// fails before it is called (with that failure's own alert), so it cannot
/// override a rejection. Use [`Trust::platform_verifier`] to delegate server trust.
///
/// [`VerifierError::Refused`]: super::VerifierError::Refused
/// [`VerifierError::Unavailable`]: super::VerifierError::Unavailable
pub trait CertificateVerifier: Send + Sync {
    /// Checks `peer`. An [`AlertDescription`](super::AlertDescription) or a
    /// [`CertificateReason`](super::CertificateReason) converts into a refusal,
    /// and `?` passes on what
    /// [`verify_with`](PeerCertificates::verify_with) found.
    ///
    /// A panic is no answer. It goes on in whoever runs the handshake, also if this
    /// [blocks](Self::blocks) and ran on another thread. The panic hook is not called again
    /// for that. If the handshake was given up before, the panic ends on that thread.
    fn verify(&self, peer: &PeerCertificates<'_>) -> Result<(), super::VerifierError>;

    /// Whether `verify` can wait on disk or network. A connection using such
    /// a verifier reports it through
    /// [`Connection::verifier_blocks`](super::Connection::verifier_blocks),
    /// and `TlsStream::new_async` and `new_futures` then feed handshake bytes on another
    /// thread. The default is `false`.
    ///
    /// Give one that can wait a timeout of its own. Nothing else ends its call, which keeps the
    /// thread and the TLS session also after the handshake was given up, and there is a
    /// limit for the whole process on how many may do so. `TlsStream::new_async` says which. That
    /// thread is used again, for the peers of other connections and other verifiers: put back
    /// whatever `verify` changes for its thread, and leave nothing of one peer there for the next.
    fn blocks(&self) -> bool {
        false
    }
}

/// What TLS itself established about a peer's certificate before it called a
/// [`CertificateVerifier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateVerification {
    /// Nothing: verification is off or delegated to a platform verifier.
    Unchecked,
    /// The built-in verification accepted the chain (trust anchor, validity,
    /// revocation), and no name was compared: the chain is a client's, or
    /// the configuration
    /// [accepts any name](Trust::dangerously_accept_invalid_hostnames).
    Chain,
    /// The built-in verification accepted the chain, and the certificate is
    /// for the server name.
    ChainAndName,
}

/// What a [`CertificateVerifier`] is shown: what the peer presented, and the
/// moment the handshake judges it at.
///
/// Read-only, and made by a handshake alone. To check the peer against roots,
/// CRLs or signature rules of your own, use
/// [`verify_with`](Self::verify_with). It judges the evidence
/// the built-in verification judges, at the same time, and read no clock.
///
/// ```compile_fail,E0616
/// # use straumr_tls::tls::PeerCertificates;
/// fn unstapled(mut peer: PeerCertificates<'_>) {
///     peer.role = peer.role;
/// }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct PeerCertificates<'a> {
    pub(crate) chain: &'a super::CertChain,
    pub(crate) role: PeerRole<'a>,
    pub(crate) judgement: super::pki::Judgement,
}

/// The role whose certificate usage is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerKind {
    /// A client presenting a certificate for mutual TLS.
    Client,
    /// The server of this connection.
    Server,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum PeerRole<'a> {
    Client(&'a Time),
    Server(ServerEvidence<'a>),
}
#[derive(Clone, Copy, Debug)]
pub(crate) struct ServerEvidence<'a> {
    pub(crate) name: Option<&'a super::ReferenceName>,
    pub(crate) check: NameCheck,
    pub(crate) verification: CertificateVerification,
    pub(crate) stapled: super::pki::Stapled<'a>,
    pub(crate) time: Option<&'a Time>,
}

impl<'a> PeerCertificates<'a> {
    /// The peer's chain as received, DER, leaf first.
    pub fn chain(&self) -> &'a super::CertChain {
        self.chain
    }

    /// The client's normalized reference identity. Absent on the server
    /// and on clients with verification disabled and no name configured.
    pub fn server_name(&self) -> Option<&'a super::ReferenceName> {
        match self.role {
            PeerRole::Client(_) => None,
            PeerRole::Server(server) => server.name,
        }
    }

    /// What the built-in verification established before this call.
    pub fn verification(&self) -> CertificateVerification {
        match self.role {
            PeerRole::Client(_) => CertificateVerification::Chain,
            PeerRole::Server(server) => server.verification,
        }
    }

    /// The configuration
    /// [accepts a certificate for another name](Trust::dangerously_accept_invalid_hostnames).
    /// A verifier that compares the name itself should then not refuse for
    /// that, and only for that. A request, not a finding: it says nothing
    /// about whether the name matches. Always `false` for client
    /// certificates and with verification disabled.
    pub fn name_exempt(&self) -> bool {
        matches!(self.role, PeerRole::Server(server) if server.check==NameCheck::Exempt)
    }

    /// The purpose of the certificate presented by the peer.
    pub fn kind(&self) -> PeerKind {
        match self.role {
            PeerRole::Client(_) => PeerKind::Client,
            PeerRole::Server(_) => PeerKind::Server,
        }
    }
    pub(crate) fn server(&self) -> Option<ServerEvidence<'a>> {
        match self.role {
            PeerRole::Client(_) => None,
            PeerRole::Server(server) => Some(server),
        }
    }

    /// The DER `OCSPResponse` the server stapled (RFC 6066 §8) on the
    /// certificate at `index` of [`chain`](Self::chain()). Index 0 is the leaf.
    /// Only a TLS 1.3 server can staple on the others too. `None` when there is
    /// none and on the server role.
    ///
    /// Unchecked when [`verification`](Self::verification()) is `Unchecked`.
    /// The built-in verification accepts a response only if it vouches for its
    /// certificate, but does not judge one on a certificate that the path to a
    /// trust anchor did not need.
    pub fn ocsp_response(&self, index: usize) -> Option<&'a [u8]> {
        self.server()?.stapled.ocsp(index)
    }

    /// The DER CRL the server stapled at this client's
    /// [request](ClientConfigBuilder::request_stapled_crl), as it came. It says
    /// that one was sent and no more: not that it is signed, current or about
    /// any certificate of the chain, whatever
    /// [`verification`](Self::verification()) says. `None` when the server
    /// stapled none and on the server role.
    pub fn stapled_crl(&self) -> Option<&'a [u8]> {
        self.server()?.stapled.crl
    }

    /// The time the chain is to be valid at:
    /// [`ClientConfigBuilder::verification_time`] when pinned, else a reading of
    /// [`ClientConfigBuilder::clock`]. It is the reading the built-in verification
    /// used, and a verifier checks validity at this time, not at a clock of
    /// its own.
    ///
    /// `None` when neither gives a time, which the built-in verification
    /// refuses with
    /// [`Error::NoVerificationTime`](super::Error::NoVerificationTime), as do
    /// the checks here. A verifier of its own making should refuse too:
    /// another time in its place would be a second judgement.
    pub fn verification_time(&self) -> Option<&'a Time> {
        match self.role {
            PeerRole::Client(time) => Some(time),
            PeerRole::Server(server) => server.time,
        }
    }

    /// Checks the peer for its role against `policy`, as if the
    /// handshake had been configured with it: path, validity and usage, the
    /// service name, and what the server stapled (the OCSP responses on the
    /// certificates of the path and the CRL), all at [`verification_time`](Self::verification_time()).
    ///
    /// A stapled CRL counts beside those of `policy`. One that cannot be read
    /// fails a check that nothing else fails, with
    /// [`CertificateReason::StapledCrl`](super::CertificateReason::StapledCrl). Nothing
    /// here requires the server to staple one: an issuer that neither it nor
    /// `policy` has a CRL of is not checked for revocation.
    ///
    /// The name is left out only where the handshake's own configuration
    /// [exempts it](Self::name_exempt()). Disabling verification does not, so
    /// under [`Trust::dangerously_accept_invalid_certificates`] this
    /// compares it.
    ///
    /// For a server the name and verification time must both be available.
    /// A refusal retains the judgement of this handshake.
    pub fn verify_with(&self, policy: &super::CertificatePolicy) -> Result<(), super::Error> {
        let (trust, chain) = (policy.trust(), self.chain.as_slice());
        match self.role {
            PeerRole::Client(time) => self
                .judgement
                .mark(super::pki::verify_client(&trust, chain, time, self.judgement).map(|_| ())),
            PeerRole::Server(server) => {
                let name = server.name.ok_or(super::Error::MissingServerName)?;
                let time = server.time.ok_or(super::Error::NoVerificationTime)?;
                self.judgement.mark(
                    super::pki::verify_server(
                        &trust,
                        chain,
                        server.stapled,
                        super::pki::ServerIdentityCheck::Named(name, server.check),
                        time,
                        self.judgement,
                    )
                    .map(|_| ()),
                )
            }
        }
    }
}

/// The versions an endpoint speaks. Never none.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum Versions {
    Tls12,
    Tls13,
    Both,
}

impl Versions {
    /// Those that `keep` says to keep.
    pub(crate) fn filter(self, keep: impl Fn(ProtocolVersion) -> bool) -> Option<Self> {
        let left = |v| self.each().contains(&v) && keep(v);
        Self::from_flags(
            left(ProtocolVersion::TLSv1_2),
            left(ProtocolVersion::TLSv1_3),
        )
    }

    pub(crate) fn each(self) -> &'static [ProtocolVersion] {
        match self {
            Self::Tls12 => &[ProtocolVersion::TLSv1_2],
            Self::Tls13 => &[ProtocolVersion::TLSv1_3],
            Self::Both => &[ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2],
        }
    }

    pub(crate) fn from_flags(tls12: bool, tls13: bool) -> Option<Self> {
        match (tls12, tls13) {
            (true, true) => Some(Versions::Both),
            (true, false) => Some(Versions::Tls12),
            (false, true) => Some(Versions::Tls13),
            (false, false) => None,
        }
    }
}

/// The first setting incompatible with delegated trust, in validation order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformConflict {
    /// A second certificate verifier.
    AdditionalVerifier,
    /// Locally supplied revocation lists.
    Crls,
    /// A pinned verification time.
    VerificationTime,
    /// A chain signature policy different from the public profile.
    ChainSignatures,
    /// Issuer restrictions require a path the verifier cannot report.
    IssuerPathUnavailable,
    /// A request for a stapled CRL with TLS 1.3 enabled.
    Tls13StapledCrl,
}

/// A setting or a combination of them that cannot be used, or an [`Identity`] that is
/// none.
///
/// It comes from the `build` of [`ClientConfigBuilder`] and [`ServerConfigBuilder`],
/// [`ClientPolicy::offer`], [`Trust::roots`], [`ClientAuth::new`], [`Identity::new`],
/// [`Identity::with_signer`], what a [`ServerIdentity`] is given to staple,
/// [`ClientConfig::check_automatic_signing`], the ureq connector,
/// [`RecordSizeLimit::new`] and [`CertificateMessageLimit::new`]. A connection cannot fail for any of it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ConfigError {
    /// The [`RootCertStore`](super::RootCertStore) holds no certificate, so no peer could be
    /// trusted by it. The file with the roots may have been empty, or they were never added.
    NoTrust,
    /// The reference identity is neither a DNS name nor an IP address.
    InvalidServerName(super::ReferenceNameError),
    /// The policy leaves no usable group for the enabled versions.
    NoUsableGroups,
    /// The versions that a policy was narrowed to have none in common.
    NoUsableVersions,
    /// Something goes beyond the profile of the policy, and what.
    NotInProfile(PolicySetting),
    /// The policy permits the peer no handshake signature in any version that is
    /// left.
    NoUsableSignatureSchemes,
    /// The policy lets this [`Identity`] sign in no version that it permits. A
    /// [`SigningKey::External`](super::SigningKey::External) and a
    /// [`HandshakeSigner`](super::HandshakeSigner), a local one included, cannot sign in
    /// TLS 1.2 at all.
    IdentityNotPermitted {
        /// Exclusion in TLS 1.2, absent if not requested.
        tls12: Option<super::IdentityExclusion>,
        /// Exclusion in TLS 1.3, absent if not requested.
        tls13: Option<super::IdentityExclusion>,
    },
    /// A local signer requires an in-process private key.
    LocalKeyRequired,
    /// The policy leaves no cipher suite for the versions it permits, or for a server none
    /// of the kind that its key needs.
    NoUsableCipherSuites,
    /// `h2` is among the ALPN protocols of a client that offers TLS 1.2 without what HTTP/2
    /// demands there (RFC 9113 section 9.2.2): P-256 for the key exchange, and
    /// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`.
    /// Choose a policy that offers both in TLS 1.2, use a TLS 1.3-only
    /// policy, or omit `h2`.
    Http2Baseline {
        missing_p256: bool,
        missing_suite: bool,
    },
    /// An ALPN protocol at zero-based `index` is empty or longer than 255 bytes.
    AlpnName { index: usize, length: usize },
    /// The client offer exceeds 49151 bytes, including one length byte per protocol.
    AlpnOffer { size: usize, maximum: usize },
    /// A record limit outside the RFC 8449 bounds.
    RecordSizeLimit,
    /// A [`CertificateMessageLimit`] outside of its range.
    CertificateMessageLimit,
    /// The platform or a verifier of the caller's decides about servers, and something else
    /// that decides trust is also configured: CRLs, a
    /// pinned verification time, a policy that permits other signatures on certificates
    /// than the public profile, a certificate verifier or, where TLS 1.3 is
    /// offered, a request for a stapled CRL. An
    /// [`IssuerPolicy`](super::IssuerPolicy) that refuses anything is
    /// one too, except beside `SystemTrust`, which applies it.
    PlatformVerifierConflict(PlatformConflict),
    /// A server configured a certificate verifier or CRLs without asking for certificates.
    ClientAuthRequired,
    /// [`ServerIdentity::stapled_crl`] is no CRL a client of this crate would
    /// read, and why not.
    StapledCrl(crate::x509::CrlError),
    /// [`ServerIdentity::stapled_crl`] has no `nextUpdate`. It can revoke,
    /// but tells no client that the server's certificate is good.
    StapledCrlUndated,
    /// Why [`ServerIdentity::stapled_ocsp_response`] could not read a successful response.
    StapledOcsp(crate::x509::OcspError),
    /// What is stapled, a CRL, an OCSP response or both together, does not fit into the
    /// leaf's extensions in a TLS 1.3 `Certificate` message: 65535 bytes, with 4 bytes of
    /// framing for the CRL and 8 for the response. A server for TLS 1.2 alone has room for a
    /// response of 16777211 bytes. [`ServerIdentity`] refuses a CRL or a response that is too
    /// large for every version, and `build` what is too large for those of the server.
    StaplesTooLarge { size: usize, maximum: usize },
    /// Framed TLS 1.2 CertificateStatus message body exceeds its 24-bit length.
    StatusTooLarge { size: usize, maximum: usize },
    /// The certificate list of the [`Identity`] is empty.
    IdentityChainEmpty,
    /// Too many entries to parse as a local identity.
    IdentityEntries { count: usize, maximum: usize },
    /// Too many distinct candidate issuer links.
    IdentityLinks { maximum: usize },
    /// The certificates of the [`Identity`] do not fit into a message.
    IdentityChainTooLarge { size: usize, maximum: usize },
    /// A certificate of the [`Identity`], counted from the leaf at zero, cannot be read.
    /// For issuers this covers the signature identifier and the key usage
    /// of a recognized ML-DSA public key.
    IdentityCertificate {
        index: usize,
        cause: crate::x509::Error,
    },
    /// This certificate of the [`Identity`] is signed with SHA-1, MD5 or something older, and
    /// not by itself. That it did is known only if this crate can check it, which of these it
    /// can for RSA with SHA-1 alone. A root can always be left out. A server may not send one to clients that do not ask for it (RFC 8446
    /// section 4.4.2.2), and nobody should accept it.
    IdentityWeakSignature { index: usize },
    /// The leaf certificate of the [`Identity`] says what its key is for, and signing is not
    /// among it. Every handshake here is signed.
    IdentityKeyUsage,
    /// The policy does not permit the signature on this certificate of the [`Identity`], by
    /// the issuer that the chain shows, and the chain has no other way around it. A peer with
    /// the same policy would refuse it. Whoever trusts the leaf as itself does not need its
    /// issuers, and what is not in the chain is not judged.
    IdentityIssuerNotPermitted { index: usize },
    /// The [`Identity`] has a [`SigningKey::External`](super::SigningKey::External), and what
    /// was to use the configuration drives connections by itself. A
    /// [`HandshakeSigner`](super::HandshakeSigner) does for that.
    ManualSigner,
    /// A connector for any server was given an [`Identity`]. Each of them could ask for it,
    /// wherever a redirect leads.
    ConnectorIdentity,
    /// A connector for HTTP/1.1 was given another ALPN protocol.
    ConnectorAlpn,
    /// The public key that a [`HandshakeSigner`](super::HandshakeSigner)
    /// declares cannot be read.
    SignerKey(crate::x509::Error),
    /// The key of an [`Identity`], or the one that a
    /// [`HandshakeSigner`](super::HandshakeSigner) declares, is not the key that the leaf
    /// certificate certifies. Unchecked, only the *peer* would find out, as a signature
    /// that does not verify.
    IdentityKeyMismatch,
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let text = match self {
            ConfigError::NoTrust => "there is no root certificate to trust a peer by",
            ConfigError::StapledCrl(_) => "stapled_crl cannot be used",
            ConfigError::StapledCrlUndated => "stapled_crl does not say when it expires",
            ConfigError::StapledOcsp(_) => "stapled_ocsp_response cannot be used",
            ConfigError::IdentityEntries { count, maximum } => {
                return write!(f, "identity has {count} certificates, maximum {maximum}");
            }
            ConfigError::IdentityLinks { maximum } => {
                return write!(f, "identity requires more than {maximum} issuer checks");
            }
            ConfigError::IdentityChainEmpty => "the identity has no certificate",
            ConfigError::IdentityChainTooLarge { size, maximum } => {
                return write!(
                    f,
                    "framed certificate list has {size} bytes, maximum {maximum}"
                );
            }
            ConfigError::IdentityCertificate { index, .. } => {
                return write!(f, "certificate {index} of the identity cannot be read");
            }
            ConfigError::IdentityWeakSignature { index } => {
                return write!(
                    f,
                    "certificate {index} of the identity is signed with a broken hash"
                );
            }
            ConfigError::IdentityKeyUsage => {
                "the leaf certificate of the identity does not permit its key to sign"
            }
            ConfigError::IdentityIssuerNotPermitted { index } => {
                return write!(
                    f,
                    "the policy does not permit the issuer of certificate {index} of the identity"
                );
            }
            ConfigError::ManualSigner => {
                "the identity needs a caller that signs, and there is none"
            }
            ConfigError::ConnectorIdentity => {
                "a connector for any server cannot have a client identity"
            }
            ConfigError::ConnectorAlpn => "the connector speaks http/1.1 alone",
            ConfigError::SignerKey(_) => "the public key of the handshake signer cannot be read",
            ConfigError::IdentityKeyMismatch => {
                "the signing key does not match the public key of the leaf certificate"
            }
            ConfigError::StaplesTooLarge { size, maximum } => {
                return write!(
                    f,
                    "TLS 1.3 leaf extensions have {size} bytes, maximum {maximum}"
                );
            }
            ConfigError::StatusTooLarge { size, maximum } => {
                return write!(
                    f,
                    "TLS 1.2 CertificateStatus has {size} bytes, maximum {maximum}"
                );
            }
            ConfigError::InvalidServerName(reason) => return reason.fmt(f),
            ConfigError::NoUsableGroups => "no usable key-exchange group",
            ConfigError::NoUsableVersions => "no TLS version is left",
            ConfigError::NotInProfile(setting) => {
                let why = setting.why_not();
                match setting {
                    PolicySetting::Versions(version) => return write!(f, "{why} ({version:?})"),
                    PolicySetting::KeyExchangeGroups(group) | PolicySetting::FirstShares(group) => {
                        return write!(f, "{why} ({group:?})");
                    }
                    PolicySetting::CipherSuites(suite) => return write!(f, "{why} ({suite:?})"),
                    _ => why,
                }
            }
            ConfigError::NoUsableSignatureSchemes => {
                "the policy permits no handshake signature in a usable TLS version"
            }
            ConfigError::LocalKeyRequired => "a local signer requires an in-process private key",
            ConfigError::IdentityNotPermitted { tls12, tls13 } => {
                f.write_str("the identity cannot sign in any requested version")?;
                for (version, reason) in [("1.2", tls12), ("1.3", tls13)] {
                    if let Some(reason) = reason {
                        write!(f, ", TLS {version} {reason:?}")?;
                    }
                }
                return Ok(());
            }
            ConfigError::NoUsableCipherSuites => "the policy leaves no usable cipher suite",
            ConfigError::Http2Baseline {
                missing_p256,
                missing_suite,
            } => {
                return write!(
                    f,
                    "offering h2 with TLS 1.2 requires P-256 (missing {missing_p256}) and TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (missing {missing_suite})"
                );
            }
            ConfigError::AlpnName { index, length } => {
                return write!(
                    f,
                    "ALPN name at index {index} has {length} bytes, expected 1 through 255"
                );
            }
            ConfigError::AlpnOffer { size, maximum } => {
                return write!(f, "ALPN offer has {size} bytes, maximum {maximum}");
            }
            ConfigError::RecordSizeLimit => {
                return write!(
                    f,
                    "record_size_limit must be {} to {} bytes",
                    super::limits::MIN_RECORD_SIZE_LIMIT,
                    super::limits::MAX_RECORD_SIZE_LIMIT
                );
            }
            ConfigError::CertificateMessageLimit => {
                return write!(
                    f,
                    "max_certificate_message must be {} to {} bytes",
                    super::limits::MIN_CERTIFICATE_MESSAGE,
                    super::limits::MAX_CERTIFICATE_MESSAGE
                );
            }
            ConfigError::ClientAuthRequired => {
                "a server certificate verifier or CRLs require client authentication"
            }
            ConfigError::PlatformVerifierConflict(reason) => {
                use PlatformConflict::*;
                let setting = match reason {
                    AdditionalVerifier => "an additional certificate verifier",
                    Crls => "local CRLs",
                    VerificationTime => "a pinned verification time",
                    ChainSignatures => "a custom chain signature policy",
                    IssuerPathUnavailable => "issuer restrictions without a reported path",
                    Tls13StapledCrl => "a stapled CRL request with TLS 1.3 enabled",
                };
                return write!(f, "a platform verifier cannot be combined with {setting}");
            }
        };
        f.write_str(text)
    }
}

impl core::error::Error for ConfigError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InvalidServerName(reason) => Some(reason),
            Self::StapledCrl(cause) => Some(cause),
            Self::StapledOcsp(cause) => Some(cause),
            Self::IdentityCertificate { cause, .. } | Self::SignerKey(cause) => Some(cause),
            _ => None,
        }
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
    /// The ALPN protocols to offer, best first. With `h2` see
    /// [`ConfigError::Http2Baseline`].
    pub fn alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.settings.alpn_protocols = protocols;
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

/// RFC 8449 protected plaintext limit from 64 through 16,385 bytes.
/// TLS 1.3 includes the inner content type. A connection that is for TLS 1.2 alone
/// announces 16,384 at most.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordSizeLimit(u16);
impl RecordSizeLimit {
    pub fn new(bytes: u16) -> Result<Self, ConfigError> {
        if (super::limits::MIN_RECORD_SIZE_LIMIT..=super::limits::MAX_RECORD_SIZE_LIMIT)
            .contains(&bytes)
        {
            Ok(Self(bytes))
        } else {
            Err(ConfigError::RecordSizeLimit)
        }
    }
    pub fn bytes(self) -> u16 {
        self.0
    }

    /// What to tell the peer in a message of `version` alone. TLS 1.2 has no inner
    /// content type to count, and more than its records hold may not be named
    /// (RFC 8449 §4). A hello for both versions names what TLS 1.3 allows.
    pub(crate) fn announced(self, version: super::version::Version) -> u16 {
        self.0
            .min(super::limits::MAX_RECORD_SIZE_LIMIT - 1 + version.inner_type())
    }

    pub(crate) fn send_cap(self, version: super::version::Version) -> usize {
        usize::from(self.announced(version) - version.inner_type())
    }

    /// TLS 1.3 counts the entire inner plaintext, including any padding.
    pub(crate) fn accepts_inbound(self, version: super::version::Version, len: usize) -> bool {
        len <= usize::from(self.announced(version))
    }
}

/// How many bytes the Certificate message of a peer may have, its header of four included: from 1 KiB to 512 KiB.
///
/// A connection can have to keep that much for a peer that is not authenticated yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertificateMessageLimit(usize);
impl CertificateMessageLimit {
    /// 128 KiB unless it is set.
    pub const DEFAULT: Self = Self(super::limits::DEFAULT_CERTIFICATE_MESSAGE);

    /// Fails with [`ConfigError::CertificateMessageLimit`] outside of the range.
    pub fn new(bytes: usize) -> Result<Self, ConfigError> {
        if (super::limits::MIN_CERTIFICATE_MESSAGE..=super::limits::MAX_CERTIFICATE_MESSAGE)
            .contains(&bytes)
        {
            Ok(Self(bytes))
        } else {
            Err(ConfigError::CertificateMessageLimit)
        }
    }
    pub fn bytes(self) -> usize {
        self.0
    }
    pub(crate) fn bound(self) -> super::limits::Bound<usize> {
        super::limits::certificate_message(self.0)
    }
}

#[test]
fn configured_limits() {
    for n in [0, 1023, 512 * 1024 + 1, usize::MAX] {
        let refused = Err(ConfigError::CertificateMessageLimit);
        assert_eq!(CertificateMessageLimit::new(n), refused);
    }
    for n in [1024, 512 * 1024] {
        assert_eq!(CertificateMessageLimit::new(n).unwrap().bytes(), n);
    }
    for n in [0, 63, 16386, u16::MAX] {
        assert_eq!(RecordSizeLimit::new(n), Err(ConfigError::RecordSizeLimit));
    }
    for (version, min_cap, max_len) in [
        (super::version::Version::Tls12, 64, 16384),
        (super::version::Version::Tls13, 63, 16385),
    ] {
        let min = RecordSizeLimit::new(64).unwrap();
        assert_eq!(min.send_cap(version), min_cap);
        assert!(min.accepts_inbound(version, 64));
        assert!(!min.accepts_inbound(version, 65));
        let max = RecordSizeLimit::new(16385).unwrap();
        assert_eq!(usize::from(max.announced(version)), max_len);
        assert_eq!(min.announced(version), 64);
        assert_eq!(max.send_cap(version), 16384);
        assert!(max.accepts_inbound(version, max_len));
        assert!(!max.accepts_inbound(version, max_len + 1));
    }
}
