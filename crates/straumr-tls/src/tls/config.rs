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
use super::identity::Identity;
use super::keylog::KeyLog;
use super::pki::{CrlStore, IssuerPolicy, RootCertStore};
use super::plan::{ClientPlan, ServerPlan};
use super::policy::{ClientPolicy, Offer, PolicySetting, Resolved, ServerPolicy};
use super::version::ProtocolVersion;
use crate::tls::SupportedCipherSuite;
use crate::x509::Time;
use straumr_diagnostics::TlsRole;

/// Client-authentication policy for a server (mTLS).
#[derive(Clone)]
#[non_exhaustive]
pub struct ClientAuth {
    /// Trust anchors for verifying the peer's chain.
    pub roots: RootCertStore,
    /// When `true`, a missing client certificate causes `certificate_required`
    /// in TLS 1.3 and `handshake_failure` in TLS 1.2. When `false`, anonymous
    /// clients are allowed.
    pub required: bool,
}

impl ClientAuth {
    /// Construct a [`ClientAuth`] policy from a trust store and a
    /// `required` flag (see the field for semantics). Cross-crate-friendly
    /// alternative to literal construction, which is forbidden by
    /// `#[non_exhaustive]`.
    pub fn new(roots: RootCertStore, required: bool) -> Self {
        Self { roots, required }
    }
}

/// Whether a server certificate must be for the name the client asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NameCheck {
    Required,
    /// Set by [`ClientConfigBuilder::dangerously_accept_invalid_hostnames`] alone.
    Exempt,
}

#[derive(Clone)]
pub(crate) enum ServerAuth {
    Builtin(NameCheck),
    Dangerous,
    Platform(PlatformVerifier, NameCheck),
}

/// Who decides about a server in place of the built-in path check.
#[derive(Clone)]
pub(crate) enum PlatformVerifier {
    /// A verifier of the caller's, which gives its verdict and no more.
    Opaque(Arc<dyn CertificateVerifier>),
    /// The verifier of this machine, which also says what path it chose.
    #[cfg(feature = "system-trust")]
    System(Arc<dyn PathVerifier>),
}

impl PlatformVerifier {
    /// Whether the rules for the issuers of a path can be applied to its verdict.
    fn tells_the_path(&self) -> bool {
        match self {
            Self::Opaque(_) => false,
            #[cfg(feature = "system-trust")]
            Self::System(_) => true,
        }
    }
}

/// A verifier that tells what its acceptance rests on.
#[cfg(feature = "system-trust")]
pub(crate) trait PathVerifier: Send + Sync {
    /// The path of a server that is accepted. It is one chain of certificates from
    /// the server's up to a trust anchor, each followed by its issuer. More chains
    /// follow if the anchor is trusted because of another one, see
    /// `CERT_CHAIN_CONTEXT` of Windows.
    fn accepted_path(
        &self,
        peer: &PeerCertificates<'_>,
    ) -> Result<Vec<Vec<Vec<u8>>>, super::VerifierError>;

    /// Whether the caller supplied this very certificate as a root. Only then may a
    /// server show one that says CA: it is trusted as itself.
    fn supplied(&self, _cert: &[u8]) -> bool {
        false
    }
}

impl Default for ServerAuth {
    fn default() -> Self {
        Self::Builtin(NameCheck::Required)
    }
}

impl ServerAuth {
    /// The same trust without the name. From `Dangerous` this is the
    /// built-in check: the later, narrower choice replaces the earlier one.
    pub(crate) fn exempt_name(self) -> Self {
        match self {
            Self::Builtin(_) | Self::Dangerous => Self::Builtin(NameCheck::Exempt),
            Self::Platform(verifier, _) => Self::Platform(verifier, NameCheck::Exempt),
        }
    }
    pub(crate) fn name_check(&self) -> NameCheck {
        match self {
            Self::Builtin(name) | Self::Platform(_, name) => *name,
            // Nothing is checked, but nobody asked for the exemption either.
            Self::Dangerous => NameCheck::Required,
        }
    }
    pub(crate) fn requires_name(&self) -> bool {
        !matches!(self, Self::Dangerous)
    }
    pub(crate) fn chain_status(&self) -> ChainStatus {
        match self {
            Self::Builtin(_) => ChainStatus::Verified,
            Self::Dangerous | Self::Platform(..) => ChainStatus::Unchecked,
        }
    }
}

/// Whether the built-in path check applies. Platform verification runs
/// separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChainStatus {
    Verified,
    Unchecked,
}

/// Supplies the time certificates are checked at.
pub trait Clock: Send + Sync {
    /// Seconds since the Unix epoch, or `None` if wall time is unavailable.
    fn unix_seconds(&self) -> Option<u64>;
}

/// The operating system's wall clock.
#[derive(Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn unix_seconds(&self) -> Option<u64> {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|duration| duration.as_secs())
    }
}

/// What a client and a server can both be told.
#[derive(Clone)]
pub(crate) struct Common {
    pub(crate) clock: Arc<dyn Clock>,
    /// The default is that of the platform, where there is one.
    pub(crate) rng: Option<Arc<dyn EntropySource>>,
    pub(crate) crls: CrlStore,
    pub(crate) verification_time: Option<Time>,
    pub(crate) alpn_protocols: Vec<Vec<u8>>,
    pub(crate) record_size_limit: Option<RecordSizeLimit>,
    pub(crate) require_extended_master_secret: bool,
    pub(crate) key_log: Option<Arc<dyn KeyLog>>,
    pub(crate) certificate_verifier: Option<Arc<dyn CertificateVerifier>>,
}

impl Default for Common {
    fn default() -> Self {
        Self {
            clock: Arc::new(SystemClock),
            rng: crate::rng::platform_source(),
            crls: CrlStore::new(),
            verification_time: None,
            alpn_protocols: Vec::new(),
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
        if !super::codec::extension::alpn_names(&self.alpn_protocols) {
            return Err(ConfigError::Alpn);
        }
        Ok(())
    }
}

/// What a client was asked to be.
#[derive(Clone)]
pub(crate) struct ClientSettings {
    pub(crate) policy: ClientPolicy,
    pub(crate) common: Common,
    pub(crate) identity: Option<Identity>,
    pub(crate) roots: RootCertStore,
    pub(crate) server_auth: ServerAuth,
    pub(crate) request_stapled_crl: bool,
}

impl ClientSettings {
    /// What comes of it, or why nothing can.
    fn resolve(&self) -> Result<Resolved<ClientPlan>, ConfigError> {
        let private = self.policy.is_private();
        let resolved = self.policy.resolve(self.identity.as_ref())?;
        self.common.check(private)?;
        // A server names one of its list, a client all of them.
        if !super::codec::extension::alpn_fits(&self.common.alpn_protocols) {
            return Err(ConfigError::Alpn);
        }
        self.check_trust(private, &resolved)?;
        let plan = &resolved.plan;
        let old = plan.versions != Versions::Tls13;
        let baseline = plan.groups.contains(&NamedGroup::Secp256r1)
            && plan
                .suites
                .contains(&SupportedCipherSuite::EcdheRsaAes128GcmSha256);
        if old && !baseline && self.common.alpn_protocols.iter().any(|p| p == H2) {
            return Err(ConfigError::Http2NeedsTls13);
        }
        Ok(resolved)
    }

    /// Trust is chosen apart from the algorithms, and not every choice can enforce them.
    fn check_trust(
        &self,
        private: bool,
        resolved: &Resolved<ClientPlan>,
    ) -> Result<(), ConfigError> {
        if private {
            let unchecked = match self.server_auth {
                ServerAuth::Dangerous => Some(PolicySetting::UncheckedCertificates),
                ServerAuth::Builtin(NameCheck::Exempt)
                | ServerAuth::Platform(_, NameCheck::Exempt) => Some(PolicySetting::UncheckedNames),
                ServerAuth::Builtin(NameCheck::Required)
                | ServerAuth::Platform(_, NameCheck::Required) => None,
            };
            if let Some(setting) = unchecked {
                return Err(ConfigError::NotInProfile(setting));
            }
        }
        let ServerAuth::Platform(verifier, _) = &self.server_auth else {
            return Ok(());
        };
        let common = &self.common;
        let conflict = common.certificate_verifier.is_some()
            || !self.roots.is_empty()
            || self.roots.distrusts_any()
            || !common.crls.is_empty()
            || common.verification_time.is_some()
            // It decides about the algorithms of the chain and is not told of others.
            || !resolved.signatures.has_public_chains()
            // Where the path is not known, nobody could tell who issued what.
            || (resolved.issuers.restricts() && !verifier.tells_the_path())
            // Nor does it look at a stapled CRL, which TLS 1.2 has no place for.
            || (self.request_stapled_crl && resolved.plan.versions != Versions::Tls12);
        if conflict {
            return Err(ConfigError::PlatformVerifierConflict);
        }
        Ok(())
    }
}

/// HTTP/2. In TLS 1.2 it has demands of its own (RFC 9113 section 9.2).
pub(crate) const H2: &[u8] = b"h2";

/// What a server was asked to be.
#[derive(Clone)]
pub(crate) struct ServerSettings {
    pub(crate) policy: ServerPolicy,
    pub(crate) common: Common,
    pub(crate) identity: Identity,
    pub(crate) client_auth: Option<ClientAuth>,
    pub(crate) stapled_crl: Option<Vec<u8>>,
    pub(crate) stapled_ocsp_response: Option<Vec<u8>>,
    /// What a TLS 1.3 server staples on each certificate of its chain besides
    /// that, for tests of clients: this server staples on the leaf alone.
    #[cfg(test)]
    pub(crate) chain_ocsp_responses: Vec<Option<Vec<u8>>>,
    /// Staples whatever it was given, for tests of clients.
    #[cfg(test)]
    pub(crate) unchecked_staples: bool,
}

impl ServerSettings {
    fn resolve(&self) -> Result<Resolved<ServerPlan>, ConfigError> {
        let resolved = self.policy.resolve(&self.identity)?;
        self.common.check(self.policy.is_private())?;
        #[cfg(test)]
        if self.unchecked_staples {
            return Ok(resolved);
        }
        self.check_staples(resolved.plan.versions)?;
        Ok(resolved)
    }

    /// The clients that ask would refuse the server over a staple that they cannot read.
    fn check_staples(&self, versions: Versions) -> Result<(), ConfigError> {
        let (ocsp, crl) = (
            self.stapled_ocsp_response.as_deref(),
            self.stapled_crl.as_deref(),
        );
        if ocsp.is_some_and(<[u8]>::is_empty) {
            return Err(ConfigError::StapledOcspEmpty);
        }
        // Size first: it bounds what is parsed.
        use super::codec::extension::{staples_fit, status_fits};
        let fits = if versions == Versions::Tls12 {
            status_fits(ocsp)
        } else {
            staples_fit(ocsp, crl)
        };
        if !fits {
            return Err(ConfigError::StaplesTooLarge);
        }
        if versions != Versions::Tls12
            && let Some(crl) = crl
        {
            let staple = CrlStore::from_staple(crl).map_err(ConfigError::StapledCrl)?;
            if !staple.is_dated() {
                return Err(ConfigError::StapledCrlUndated);
            }
        }
        Ok(())
    }
}

/// How a client connects, from [`ClientConfig::builder`]. It is cheap to clone, and one
/// serves any number of connections.
#[derive(Clone)]
pub struct ClientConfig {
    pub(crate) settings: Arc<ClientSettings>,
    pub(crate) server_name: Option<super::ReferenceName>,
    pub(crate) engines: Arc<ClientEngines>,
}

/// How a server answers, from [`ServerConfig::builder`]. It is cheap to clone, and one
/// serves any number of connections.
#[derive(Clone)]
pub struct ServerConfig {
    pub(crate) settings: Arc<ServerSettings>,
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
            rng,
            crls,
            verification_time,
            alpn_protocols,
            record_size_limit,
            require_extended_master_secret,
            key_log,
            certificate_verifier,
        } = self;
        f.debug_struct("Common")
            .field("clock", &"configured")
            .field("rng", &rng.is_some())
            .field("crls", &!crls.is_empty())
            .field("verification_time", &verification_time.is_some())
            .field("alpn_protocols", &!alpn_protocols.is_empty())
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
            identity,
            roots,
            server_auth,
            request_stapled_crl,
        } = self.settings.as_ref();
        let (auth, checks_name) = match server_auth {
            ServerAuth::Builtin(check) => ("builtin", matches!(check, NameCheck::Required)),
            ServerAuth::Platform(_, check) => ("platform", matches!(check, NameCheck::Required)),
            ServerAuth::Dangerous => ("disabled", false),
        };
        f.debug_struct("ClientConfig")
            .field("common", common)
            .field("private_policy", &policy.is_private())
            .field("server_name", &self.server_name.is_some())
            .field("identity", &identity.is_some())
            .field("roots", &!roots.is_empty())
            .field("server_auth", &auth)
            .field("checks_name", &checks_name)
            .field("request_stapled_crl", request_stapled_crl)
            .finish()
    }
}

impl core::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let ServerSettings {
            policy,
            common,
            identity: _,
            client_auth,
            stapled_crl,
            stapled_ocsp_response,
            #[cfg(test)]
                chain_ocsp_responses: _,
            #[cfg(test)]
                unchecked_staples: _,
        } = self.settings.as_ref();
        f.debug_struct("ServerConfig")
            .field("common", common)
            .field("private_policy", &policy.is_private())
            .field("identity", &true)
            .field("client_auth", &client_auth.is_some())
            .field("stapled_crl", &stapled_crl.is_some())
            .field("stapled_ocsp_response", &stapled_ocsp_response.is_some())
            .finish()
    }
}

impl ClientConfig {
    /// Whether this configuration exports traffic secrets to a key log.
    pub fn logs_keys(&self) -> bool {
        self.settings.common.key_log.is_some()
    }

    /// A client that permits what `policy` does and trusts nobody yet. The policy stays,
    /// here and in what [`to_builder`](Self::to_builder) makes of the result.
    pub fn builder(policy: ClientPolicy) -> ClientConfigBuilder {
        ClientConfigBuilder {
            settings: ClientSettings {
                policy,
                common: Common::default(),
                identity: None,
                roots: RootCertStore::new(),
                server_auth: ServerAuth::default(),
                request_stapled_crl: false,
            },
            server_name: None,
            pending_name: None,
        }
    }

    /// A builder starting from this configuration, to change some settings
    /// and [`build`](ClientConfigBuilder::build) a new one; this one is unchanged.
    pub fn to_builder(&self) -> ClientConfigBuilder {
        ClientConfigBuilder {
            settings: (*self.settings).clone(),
            server_name: self.server_name.clone(),
            pending_name: None,
        }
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
        &self.engines.offer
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
    /// [`ClientConfigBuilder::platform_verifier`] and
    /// [`ClientConfigBuilder::dangerously_accept_invalid_certificates`].
    ///
    /// The policy holds no time and no name. A pinned
    /// [`ClientConfigBuilder::verification_time`], a hostname exemption and an
    /// additional [`CertificateVerifier`] stay with the configuration.
    pub fn server_policy(&self) -> Option<super::CertificatePolicy> {
        let common = &self.engines.common;
        (common.chain_status == ChainStatus::Verified).then(|| common.policy_over(&common.roots))
    }

    /// The ALPN protocols offered, in preference order.
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.settings.common.alpn_protocols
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
    /// certificates. The policy stays, here and in what
    /// [`to_builder`](Self::to_builder) makes of the result.
    pub fn builder(policy: ServerPolicy, identity: Identity) -> ServerConfigBuilder {
        ServerConfigBuilder {
            settings: ServerSettings {
                policy,
                common: Common::default(),
                identity,
                client_auth: None,
                stapled_crl: None,
                stapled_ocsp_response: None,
                #[cfg(test)]
                chain_ocsp_responses: Vec::new(),
                #[cfg(test)]
                unchecked_staples: false,
            },
        }
    }

    /// A builder starting from this configuration, to change some settings
    /// and [`build`](ServerConfigBuilder::build) a new one; this one is unchanged.
    pub fn to_builder(&self) -> ServerConfigBuilder {
        ServerConfigBuilder {
            settings: (*self.settings).clone(),
        }
    }

    /// What client certificates are checked against, or `None` without
    /// [`ServerConfigBuilder::client_auth`]. It holds no time, and an additional
    /// [`CertificateVerifier`] stays with the configuration.
    pub fn client_policy(&self) -> Option<super::CertificatePolicy> {
        let common = &self.engines.common;
        let auth = common.client_auth.as_ref()?;
        Some(common.policy_over(&auth.roots))
    }

    /// Who the server is.
    pub fn identity(&self) -> &Identity {
        &self.settings.identity
    }

    /// Fails with [`ConfigError::ManualSigner`] if somebody has to answer
    /// [`Connection::signature_request`](super::Connection::signature_request) by hand in
    /// every TLS 1.3 handshake. A [`TlsStream`](crate::TlsStream) does not, so whoever
    /// accepts for one asks this first.
    pub fn check_automatic_signing(&self) -> Result<(), ConfigError> {
        self.settings.identity.check_automatic()
    }

    /// The configured ALPN protocols, in preference order. An empty list
    /// disables ALPN. TLS 1.2 skips `h2` during selection.
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.settings.common.alpn_protocols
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
/// override a rejection. Use [`ClientConfigBuilder::platform_verifier`] to delegate server trust.
///
/// [`VerifierError::Refused`]: super::VerifierError::Refused
/// [`VerifierError::Unavailable`]: super::VerifierError::Unavailable
pub trait CertificateVerifier: Send + Sync {
    /// Checks `peer`. An [`AlertDescription`](super::AlertDescription) or a
    /// [`CertificateReason`](super::CertificateReason) converts into a refusal,
    /// and `?` passes on what
    /// [`verify_server_with`](PeerCertificates::verify_server_with) found.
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
    /// [accepts any name](ClientConfigBuilder::dangerously_accept_invalid_hostnames).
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
/// [`verify_server_with`](Self::verify_server_with) or
/// [`verify_client_with`](Self::verify_client_with): they judge the evidence
/// the built-in verification judges, at the same time, and read no clock.
///
/// ```compile_fail,E0616
/// # use straumr_tls::tls::PeerCertificates;
/// fn unstapled(mut peer: PeerCertificates<'_>) {
///     peer.verification_time = None;
/// }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct PeerCertificates<'a> {
    pub(crate) chain: &'a super::CertChain,
    pub(crate) server_name: Option<&'a super::ReferenceName>,
    pub(crate) verification: CertificateVerification,
    pub(crate) name_exempt: bool,
    pub(crate) peer_is_server: bool,
    pub(crate) stapled: super::conn::peer::Stapled<'a>,
    pub(crate) verification_time: Option<&'a Time>,
}

impl<'a> PeerCertificates<'a> {
    /// The peer's chain as received, DER, leaf first.
    pub fn chain(&self) -> &'a super::CertChain {
        self.chain
    }

    /// The client's normalized reference identity. Absent on the server
    /// and on clients with verification disabled and no name configured.
    pub fn server_name(&self) -> Option<&'a super::ReferenceName> {
        self.server_name
    }

    /// What the built-in verification established before this call.
    pub fn verification(&self) -> CertificateVerification {
        self.verification
    }

    /// The configuration
    /// [accepts a certificate for another name](ClientConfigBuilder::dangerously_accept_invalid_hostnames).
    /// A verifier that compares the name itself should then not refuse for
    /// that, and only for that. A request, not a finding: it says nothing
    /// about whether the name matches. Always `false` for client
    /// certificates and with verification disabled.
    pub fn name_exempt(&self) -> bool {
        self.name_exempt
    }

    /// `true` when this is a server's chain (we are the client), `false`
    /// for a client certificate a server checks (mTLS).
    pub fn peer_is_server(&self) -> bool {
        self.peer_is_server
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
        self.stapled.ocsp(index)
    }

    /// The DER CRL the server stapled at this client's
    /// [request](ClientConfigBuilder::request_stapled_crl), as it came. It says
    /// that one was sent and no more: not that it is signed, current or about
    /// any certificate of the chain, whatever
    /// [`verification`](Self::verification()) says. `None` when the server
    /// stapled none and on the server role.
    pub fn stapled_crl(&self) -> Option<&'a [u8]> {
        self.stapled.crl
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
        self.verification_time
    }

    /// Checks a server against `policy` with the built-in checks, as if the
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
    /// under [`ClientConfigBuilder::dangerously_accept_invalid_certificates`] this
    /// compares it.
    ///
    /// Fails with [`Error::InappropriateState`](super::Error::InappropriateState)
    /// for a client's certificates, with
    /// [`Error::NoVerificationTime`](super::Error::NoVerificationTime) without
    /// a time and with
    /// [`Error::MissingServerName`](super::Error::MissingServerName) without a
    /// name, exempt or not.
    ///
    /// A verifier returns the error with `?`: a refused certificate stays
    /// refused, for the same reason, and anything else becomes
    /// [`VerifierError::Unavailable`](super::VerifierError::Unavailable).
    pub fn verify_server_with(
        &self,
        policy: &super::CertificatePolicy,
    ) -> Result<(), super::Error> {
        if !self.peer_is_server {
            return Err(super::Error::InappropriateState);
        }
        let name = self.server_name.ok_or(super::Error::MissingServerName)?;
        let time = self
            .verification_time
            .ok_or(super::Error::NoVerificationTime)?;
        let check = if self.name_exempt {
            NameCheck::Exempt
        } else {
            NameCheck::Required
        };
        super::conn::peer::verify_server(
            &policy.trust(),
            self.chain,
            self.stapled,
            name,
            check,
            time,
        )
        .map(|_| ())
    }

    /// Checks a client's certificates against `policy`, whose roots are then
    /// the ones trusted to certify clients, at
    /// [`verification_time`](Self::verification_time()).
    ///
    /// Fails with [`Error::InappropriateState`](super::Error::InappropriateState)
    /// for a server's certificates. The other errors are those of
    /// [`verify_server_with`](Self::verify_server_with).
    pub fn verify_client_with(
        &self,
        policy: &super::CertificatePolicy,
    ) -> Result<(), super::Error> {
        if self.peer_is_server {
            return Err(super::Error::InappropriateState);
        }
        let time = self
            .verification_time
            .ok_or(super::Error::NoVerificationTime)?;
        policy.verify_client_chain(self.chain.as_slice(), time)
    }
}

/// A caller-supplied entropy source (e.g. a TPM/HSM RNG), installed via
/// `rng` of the builders.
///
/// Implementations MUST be cryptographically secure - the bytes seed keys,
/// nonces, and signature salts. There is one way to draw, and it can fail, so a
/// source that fails has to say so. It takes `&self` (not `&mut self`) so one
/// source can be shared across connections behind an `Arc`.
pub trait EntropySource: Send + Sync {
    /// Fills all of `dest` with cryptographically secure random bytes.
    ///
    /// An implementation returns `Ok` only once every byte is written. If it
    /// cannot do that, it returns an error, and does not panic or pass off
    /// other bytes as random. After an error `dest` can hold anything, and the
    /// caller discards it.
    ///
    /// Calls can come from several threads at once. The implementation owns
    /// any synchronization that its source needs.
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), crate::rng::RngError>;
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

/// A setting or a combination of them that cannot be used, or an [`Identity`] that is
/// none.
///
/// It comes from the `build` of [`ClientConfigBuilder`] and [`ServerConfigBuilder`],
/// [`ClientPolicy::offer`], [`Identity::new`], [`Identity::with_signer`],
/// [`ClientConfig::check_automatic_signing`], the ureq connector and
/// [`RecordSizeLimit::new`]. A connection cannot fail for any of it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ConfigError {
    /// The reference identity is neither a DNS name nor an IP address.
    InvalidServerName,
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
    IdentityNotPermitted,
    /// The policy leaves no cipher suite for the versions it permits, or for a server none
    /// of the kind that its key needs.
    NoUsableCipherSuites,
    /// `h2` is among the ALPN protocols of a client that offers TLS 1.2 without what HTTP/2
    /// demands there (RFC 9113 section 9.2.2): P-256 for the key exchange, and
    /// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`.
    /// Choose a policy that offers both in TLS 1.2, use a TLS 1.3-only
    /// policy, or omit `h2`.
    Http2NeedsTls13,
    /// An ALPN protocol is empty or longer than 255 bytes, or a client offers more of them
    /// than there is always room for in a hello: 49151 bytes, with one for the length of each.
    Alpn,
    /// No entropy source: the sans-I/O engine takes randomness as an input
    /// and never falls back to a default, so where the platform has none, set `rng` on
    /// the builder.
    MissingEntropySource,
    /// A record limit outside the RFC 8449 bounds.
    RecordSizeLimit,
    /// The platform or a verifier of the caller's decides about servers, and something else
    /// that decides trust is also configured: roots, distrust entries, CRLs, a
    /// pinned verification time, a policy that permits other signatures on certificates
    /// than the public profile, a certificate verifier or, where TLS 1.3 is
    /// offered, a request for a stapled CRL. An [`IssuerPolicy`] that refuses anything is
    /// one too, except beside `SystemTrust`, which applies it.
    PlatformVerifierConflict,
    /// [`ServerConfigBuilder::stapled_crl`] is no CRL a client of this crate would
    /// read, and why not.
    StapledCrl(super::StoreError),
    /// [`ServerConfigBuilder::stapled_crl`] has no `nextUpdate`. It can revoke,
    /// but tells no client that the server's certificate is good.
    StapledCrlUndated,
    /// [`ServerConfigBuilder::stapled_ocsp_response`] has no bytes.
    StapledOcspEmpty,
    /// The stapled CRL and OCSP response do not fit into the leaf's extensions
    /// in a TLS 1.3 `Certificate` message: 65535 bytes, with 4 bytes of
    /// framing for the CRL and 8 for the response. A server for TLS 1.2 alone has room for
    /// 16 MiB.
    StaplesTooLarge,
    /// The certificate list of the [`Identity`] is empty.
    IdentityChainEmpty,
    /// The certificates of the [`Identity`] do not fit into a message.
    IdentityChainTooLarge,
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
            ConfigError::StapledCrl(_) => "stapled_crl cannot be used",
            ConfigError::StapledCrlUndated => "stapled_crl does not say when it expires",
            ConfigError::StapledOcspEmpty => "the stapled OCSP response is empty",
            ConfigError::IdentityChainEmpty => "the identity has no certificate",
            ConfigError::IdentityChainTooLarge => "the certificates of the identity are too large",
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
            ConfigError::StaplesTooLarge => "the stapled CRL and OCSP response are too large",
            ConfigError::InvalidServerName => "invalid TLS server name",
            ConfigError::NoUsableGroups => "no usable key-exchange group",
            ConfigError::NoUsableVersions => "no TLS version is left",
            ConfigError::NotInProfile(setting) => setting.why_not(),
            ConfigError::NoUsableSignatureSchemes => {
                "the policy permits no handshake signature in a usable TLS version"
            }
            ConfigError::IdentityNotPermitted => {
                "the policy does not let the identity sign in any TLS version it permits"
            }
            ConfigError::NoUsableCipherSuites => "the policy leaves no usable cipher suite",
            ConfigError::Http2NeedsTls13 => {
                "offering h2 with TLS 1.2 requires P-256 and TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
            }
            ConfigError::Alpn => "the ALPN protocols cannot be put into a hello",
            ConfigError::MissingEntropySource => "there is no entropy source",
            ConfigError::RecordSizeLimit => {
                return write!(
                    f,
                    "record_size_limit must be {} to {} bytes",
                    RecordSizeLimit::MIN,
                    super::codec::extension::RECORD_SIZE_LIMIT_MAX
                );
            }
            ConfigError::PlatformVerifierConflict => {
                "a platform verifier cannot be combined with other trust settings"
            }
        };
        f.write_str(text)
    }
}

impl core::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::StapledCrl(cause) => Some(cause),
            Self::IdentityCertificate { cause, .. } | Self::SignerKey(cause) => Some(cause),
            _ => None,
        }
    }
}

/// Sets what a [`ClientConfig`] is made of.
///
/// Trust is a choice of its own: [`roots`](Self::roots) for the built-in verification,
/// `system_trust` or [`platform_verifier`](Self::platform_verifier). The algorithms are
/// those of the policy.
pub struct ClientConfigBuilder {
    pub(crate) settings: ClientSettings,
    server_name: Option<super::ReferenceName>,
    // Only a new name needs parsing. One from a configuration is valid.
    pending_name: Option<String>,
}

/// Sets what a [`ServerConfig`] is made of.
pub struct ServerConfigBuilder {
    pub(crate) settings: ServerSettings,
}

/// The settings of [`Common`], and the rule for issuers, for a builder.
macro_rules! common_settings {
    ($builder:ident, $policy:ident) => {
        impl $builder {
            /// Supplies the clock certificates are checked by. A platform verifier may
            /// apply a time policy of its own.
            pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
                self.settings.common.clock = clock;
                self
            }

            /// Draws all randomness, for keys, randoms and signature salts, from `source`
            /// (e.g. a TPM/HSM RNG) instead of the platform's
            /// [`OsRng`][crate::rng::OsRng]. See [`EntropySource`].
            pub fn rng(mut self, source: Arc<dyn EntropySource>) -> Self {
                self.settings.common.rng = Some(source);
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

            #[doc = concat!(
                "Decides which keys the issuers of the peer's certificates may have, in ",
                "place of what the policy says, as [`", stringify!($policy),
                "::issuers`] does. It is the one part of a policy that a builder can change."
            )]
            pub fn issuers(mut self, rule: IssuerPolicy) -> Self {
                self.settings.policy = self.settings.policy.issuers(rule);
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

common_settings!(ClientConfigBuilder, ClientPolicy);
common_settings!(ServerConfigBuilder, ServerPolicy);

impl ClientConfigBuilder {
    /// Replace the trust anchors.
    pub fn roots(mut self, store: RootCertStore) -> Self {
        self.settings.roots = store;
        self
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
    /// [`ConfigError::Http2NeedsTls13`].
    pub fn alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.settings.common.alpn_protocols = protocols;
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
    /// Disables authentication of the peer. Exposes traffic to active interception.
    /// None of the chain, its validity, revocation and the server's name is checked, so
    /// use this only with a pin that is checked in another way.
    ///
    /// The policy still decides about the key of the leaf and the handshake signature, and
    /// its rule for issuers is not applied. The private profile does not permit this:
    /// [`ConfigError::NotInProfile`].
    pub fn dangerously_accept_invalid_certificates(mut self) -> Self {
        self.settings.server_auth = ServerAuth::Dangerous;
        self
    }

    /// Accept a certificate issued for another name. Anyone who holds a
    /// certificate this configuration trusts, for any name at all, can then
    /// read and change the traffic. With public roots that is anyone.
    ///
    /// Only the comparison with the server name is dropped, DNS name or IP
    /// address. Every other check of the trust in use still counts: chain,
    /// validity, usage and revocation, and with a platform verifier what the
    /// platform trusts or distrusts. [`server_name`](Self::server_name) is
    /// still required, and a DNS name is still sent as SNI.
    ///
    /// Call this after choosing the trust: `platform_verifier` and
    /// `system_trust` bring the name check back, and
    /// `dangerously_accept_invalid_certificates` before it is undone, which
    /// leaves the configured roots. It holds for every connection made from
    /// the configuration, whatever name [`ClientConfig::with_server_name`] gives
    /// it, so keep a separate configuration for the server that needs it. The private
    /// profile does not permit it.
    pub fn dangerously_accept_invalid_hostnames(mut self) -> Self {
        self.settings.server_auth = self.settings.server_auth.exempt_name();
        self
    }
    /// The built-in verification of chain and name, whatever was opted out of before.
    #[cfg(feature = "system-trust")]
    pub(crate) fn restore_verification(mut self) -> Self {
        self.settings.server_auth = ServerAuth::default();
        self
    }
    /// Ask a TLS 1.3 server to staple a CRL to its certificate, off
    /// by default. The extension is this crate's own, so only a server of this
    /// crate with a [`stapled_crl`](ServerConfigBuilder::stapled_crl) answers. TLS 1.2 has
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

    /// Delegate server trust, time and revocation to a platform verifier.
    /// TLS checks leaf syntax, usage, SAN and proof of possession, and holds the key of
    /// the leaf and its handshake signature to the policy.
    ///
    /// The algorithms and the revocation of the chain are the verifier's business, and
    /// nobody else knows the path that it accepted. So other trust inputs, a rule for
    /// issuers that refuses anything, and a policy that permits less on certificates than
    /// the public profile are [`ConfigError::PlatformVerifierConflict`].
    ///
    /// Replaces an exemption set before. Under a later
    /// [`dangerously_accept_invalid_hostnames`](Self::dangerously_accept_invalid_hostnames)
    /// TLS no longer compares the SAN, and tells the verifier through
    /// [`PeerCertificates::name_exempt()`].
    pub fn platform_verifier(self, verifier: Arc<dyn CertificateVerifier>) -> Self {
        self.delegate(PlatformVerifier::Opaque(verifier))
    }
    pub(crate) fn delegate(mut self, verifier: PlatformVerifier) -> Self {
        self.settings.server_auth = ServerAuth::Platform(verifier, NameCheck::Required);
        self
    }

    /// Works out what a client with these settings does, or says why it cannot be.
    pub fn build(self) -> Result<ClientConfig, ConfigError> {
        let server_name = match self.pending_name {
            None => self.server_name,
            Some(name) => {
                Some(super::ReferenceName::parse(&name).ok_or(ConfigError::InvalidServerName)?)
            }
        };
        let resolved = self.settings.resolve()?;
        let engines = Arc::new(ClientEngines::new(&self.settings, resolved)?);
        self.settings.common.report_key_log(TlsRole::Client);
        Ok(ClientConfig {
            settings: Arc::new(self.settings),
            server_name,
            engines,
        })
    }
}

impl ServerConfigBuilder {
    /// Be `identity` instead. What was stapled to the one before goes with it, so set the
    /// staples of the new one after this.
    ///
    /// The policy as it was given decides anew what the server can do: after an RSA
    /// identity one with ECDSA has its suites again.
    pub fn identity(mut self, identity: Identity) -> Self {
        self.settings.identity = identity;
        self.settings.stapled_ocsp_response = None;
        self.settings.stapled_crl = None;
        self
    }
    /// The ALPN protocols to select from, best first. An empty list disables
    /// ALPN. With a nonempty list, a client offering ALPN must offer at least
    /// one protocol that the server can select.
    ///
    /// `h2` is never chosen in TLS 1.2. There a client that offers nothing else of the list
    /// is refused as well.
    pub fn alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.settings.common.alpn_protocols = protocols;
        self
    }
    /// Asks clients for a certificate.
    pub fn client_auth(mut self, auth: ClientAuth) -> Self {
        self.settings.client_auth = Some(auth);
        self
    }
    /// DER bytes of a CRL to staple to the leaf certificate in TLS 1.3, for
    /// clients that [ask for one](ClientConfigBuilder::request_stapled_crl).
    ///
    /// When TLS 1.3 is enabled, [`build`](Self::build) refuses a CRL that
    /// [`CrlStore::add_der`] refuses, that has no `nextUpdate` or that does not
    /// fit the message. A TLS
    /// 1.2-only configuration ignores the CRL. Whether clients can use it (its
    /// issuer, its dates, its signature) is not checked here. A client that
    /// cannot, and has no other usable CRL of that issuer, refuses the
    /// certificates the issuer signed.
    pub fn stapled_crl(mut self, der: Vec<u8>) -> Self {
        self.settings.stapled_crl = Some(der);
        self
    }
    /// DER bytes of an OCSP response to staple to
    /// the leaf cert (RFC 6066 §8). The server only emits it when the
    /// client opted in by sending `status_request` in its ClientHello.
    pub fn stapled_ocsp_response(mut self, der: Vec<u8>) -> Self {
        self.settings.stapled_ocsp_response = Some(der);
        self
    }

    /// Works out what a server with these settings does, or says why it cannot be.
    pub fn build(self) -> Result<ServerConfig, ConfigError> {
        let resolved = self.settings.resolve()?;
        let engines = Arc::new(ServerEngines::new(&self.settings, resolved)?);
        self.settings.common.report_key_log(TlsRole::Server);
        Ok(ServerConfig {
            settings: Arc::new(self.settings),
            engines,
        })
    }
}

/// RFC 8449 protected plaintext limit from 64 through 16,385 bytes.
/// TLS 1.3 includes the inner content type. A connection that is for TLS 1.2 alone
/// announces 16,384 at most.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordSizeLimit(u16);
impl RecordSizeLimit {
    const MIN: u16 = 64;

    pub fn new(bytes: u16) -> Result<Self, ConfigError> {
        if (Self::MIN..=super::codec::extension::RECORD_SIZE_LIMIT_MAX).contains(&bytes) {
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
    pub(crate) fn announced(self, version: ProtocolVersion) -> u16 {
        let inner = u16::from(version == ProtocolVersion::TLSv1_3);
        self.0
            .min(super::codec::extension::RECORD_SIZE_LIMIT_MAX - 1 + inner)
    }

    pub(crate) fn send_cap(self, version: ProtocolVersion) -> usize {
        let inner = usize::from(version == ProtocolVersion::TLSv1_3);
        (usize::from(self.0) - inner).min(super::codec::MAX_PLAINTEXT_FRAGMENT)
    }

    /// TLS 1.3 counts the entire inner plaintext, including any padding.
    pub(crate) fn accepts_inbound(self, version: ProtocolVersion, len: usize) -> bool {
        len <= self.send_cap(version) + usize::from(version == ProtocolVersion::TLSv1_3)
    }
}

#[test]
fn configured_limits() {
    for n in [0, 63, 16386, u16::MAX] {
        assert_eq!(RecordSizeLimit::new(n), Err(ConfigError::RecordSizeLimit));
    }
    for (version, min_cap, max_len) in [
        (ProtocolVersion::TLSv1_2, 64, 16384),
        (ProtocolVersion::TLSv1_3, 63, 16385),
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
