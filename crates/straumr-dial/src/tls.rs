//! How TLS peers are authenticated, for the proxy and for the origin. The
//! stream itself is straumr-tls's, which speaks tokio and futures-io alike.
//!
//! The HTTP drivers share this policy with the proxy and WebSocket dialers.
//! It lives here because it loads the roots without holding up an executor,
//! and connect enforces the offered ALPN list.
//! The TLS crate owns trust configuration and certificate verification.
mod roots;
pub use roots::RootPool;

use futures_lite::{AsyncRead, AsyncWrite};
use std::{fmt, io, sync::Arc};
use straumr_pki::ReferenceName;
#[cfg(test)]
use straumr_pki::RootCertStore;
pub use straumr_tls::TlsStream;
use straumr_tls::tls::{
    AlpnOffer, ClientConfig, ClientConfigBuilder, ClientPolicy, Connection, Trust,
};

/// Whose TLS an error is about. A connection can have both: TLS with an `https`
/// proxy, and inside of it that with the origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsPeer {
    Origin,
    Proxy,
    /// The server that straumr-proxy asked for a PAC script, before there was a
    /// connection to anybody else. No connector declares it for a transport.
    PacServer,
}

type Make = dyn Fn(&ReferenceName, &AlpnOffer) -> io::Result<ClientConfig> + Send + Sync;

/// Where the configuration comes from, and with it who is trusted.
#[derive(Clone)]
enum Source {
    /// [`straumr_pki::RootCertStore::configured`], once it is needed.
    Configured(Arc<roots::Configured>, ClientPolicy),
    Trust(Trust, ClientPolicy),
    /// All of it is the caller's.
    Factory(straumr_base::Shared<Make>),
    /// There is to be no TLS.
    Disabled,
}
/// How a TLS peer is authenticated. The default trusts the root sets that
/// are compiled in, see the `webpki-roots` and `native-roots` features and
/// [`straumr_pki::RootCertStore::configured`]. This policy and its clones share the first successful
/// load. One that fails is the failure of every connection that waited for it, and the next
/// connection after that loads again, without a pause.
#[derive(Clone)]
pub struct TlsPolicy {
    source: Source,
    overrides: Option<Overrides>,
    // Only our own sources have a stable configuration across destinations.
    compiled: Arc<std::sync::OnceLock<Result<ClientConfig, straumr_tls::tls::ConfigError>>>,
}
impl Default for TlsPolicy {
    fn default() -> Self {
        Self::of(Source::Configured(Arc::default(), ClientPolicy::default()))
    }
}
#[derive(Clone, Default)]
struct Overrides {
    /// Overrides what the configuration says about Extended Master Secret.
    ems: Option<bool>,
    entropy: Option<straumr_base::entropy::SharedEntropy>,
    clock: Option<straumr_base::Shared<dyn straumr_base::time::WallClock>>,
}
impl fmt::Debug for TlsPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsPolicy(..)")
    }
}
/// The checked reference name and exact ordered offer for one TLS route.
pub struct TlsTarget {
    name: ReferenceName,
    offer: AlpnOffer,
}
impl TlsTarget {
    /// Pair a checked reference name with its encoded ALPN offer.
    pub fn new(name: ReferenceName, offer: AlpnOffer) -> Self {
        Self { name, offer }
    }
}
impl TlsPolicy {
    /// Check only a route that needs TLS. Disabled TLS takes precedence over bad input.
    pub fn target(
        &self,
        name: &str,
        protocols: &[crate::HttpProtocol],
    ) -> Result<TlsTarget, TlsSetupError> {
        self.checked_target(name, protocols.iter().map(|p| p.alpn()))
    }
    fn checked_target<'a>(
        &self,
        name: &str,
        protocols: impl Iterator<Item = &'a [u8]>,
    ) -> Result<TlsTarget, TlsSetupError> {
        if matches!(self.source, Source::Disabled) {
            return Err(TlsSetupError::TlsDisabled);
        }
        let name = ReferenceName::parse(name)
            .map_err(|e| unusable(straumr_tls::tls::ConfigError::InvalidServerName(e)))?;
        let offer = AlpnOffer::new(protocols.map(<[u8]>::to_vec).collect())
            .map_err(|e| unusable(e.into()))?;
        Ok(TlsTarget::new(name, offer))
    }
    /// Select lazy configured roots with a shared group limit.
    pub fn lazy(pool: RootPool) -> Self {
        Self::of(Source::Configured(
            Arc::new(roots::Configured::limited(pool)),
            ClientPolicy::default(),
        ))
    }

    /// Load configured roots at startup under both the policy and process limits.
    pub async fn prepared(self) -> Result<Self, TlsSetupError> {
        self.preload().await?;
        Ok(self)
    }

    /// Load the configured roots now and report any configuration error.
    /// This blocks. Async applications can call [Self::prepared] instead.
    pub fn configured() -> Result<Self, TlsSetupError> {
        futures_lite::future::block_on(Self::default().prepared())
    }

    /// Load lazy roots into the cache shared with clones before serving requests. If a
    /// connection has a load under way, this is the outcome of that one.
    /// A custom factory still runs only for an actual server name and offer.
    pub async fn preload(&self) -> Result<(), TlsSetupError> {
        self.check()?;
        if let Source::Configured(cache, _) = &self.source {
            cache.load().await.map_err(TlsSetupError::roots)?;
        }
        Ok(())
    }

    /// Check static settings without reading files or invoking a factory.
    pub fn check(&self) -> Result<(), TlsSetupError> {
        let settings = |policy: &ClientPolicy| {
            self.overridden(ClientConfig::builder_without_trust(policy.clone()))
        };
        let checked = match &self.source {
            Source::Disabled => return Ok(()),
            Source::Factory(_) => return Ok(()),
            // Root loading is deferred until preload or the first TLS request.
            Source::Configured(_, policy) => settings(policy).check(),
            Source::Trust(trust, policy) => settings(policy).trust(trust.clone()).check(),
        };
        checked.map_err(unusable)
    }

    /// Validate a route that requires TLS. Root loading and any per-host
    /// factory remain deferred. See [`Self::uses_factory`].
    pub fn check_required(&self) -> Result<(), TlsSetupError> {
        if matches!(self.source, Source::Disabled) {
            return Err(TlsSetupError::TlsDisabled);
        }
        self.check()
    }

    /// Whether final configuration is built only when a host is known.
    pub fn uses_factory(&self) -> bool {
        matches!(self.source, Source::Factory(_))
    }

    /// Decide about peers as `trust` says: by roots of the caller's, by what this machine
    /// trusts (`Trust::system`), or by a verifier. A verifier that [blocks], and the system
    /// of Windows and macOS does, can take its time, so there the bytes of the handshake are fed
    /// on another thread. A timeout ends the wait for it, not the decision, and the process has a
    /// [limit](straumr_tls::VerifierLimit) on decisions that nobody waits for.
    ///
    /// ```
    /// use straumr_dial::tls::TlsPolicy;
    /// use straumr_dial::straumr_pki::RootCertStore;
    /// use straumr_dial::straumr_tls::tls::{ConfigError, Trust};
    /// fn private(root: &str) -> Result<TlsPolicy, Box<dyn std::error::Error>> {
    ///     let mut roots = RootCertStore::new();
    ///     roots.add_pem(root)?;
    ///     Ok(TlsPolicy::with_trust(Trust::roots(roots)?))
    /// }
    /// ```
    ///
    /// [blocks]: straumr_tls::tls::CertificateVerifier::blocks
    pub fn with_trust(trust: impl Into<Trust>) -> Self {
        Self::of(Source::Trust(trust.into(), ClientPolicy::default()))
    }
    /// Make no TLS connection, for a program that goes on without certificates. It fails
    /// with [`TlsSetupError::TlsDisabled`] before anything is dialled, whatever else is set here, and
    /// [`check`](Self::check) finds nothing wrong with it.
    pub fn disabled() -> Self {
        Self::of(Source::Disabled)
    }
    fn of(source: Source) -> Self {
        Self {
            source,
            overrides: None,
            compiled: Arc::default(),
        }
    }
    /// Build the configuration for a server name and the ALPN protocols to
    /// offer. Use this for a client identity. A verifier beside roots, CRLs and a fixed time are
    /// settings of the trust, for [`with_trust`](Self::with_trust). The dialer
    /// binds the result to the requested server. The configuration has a
    /// [`ClientPolicy`] of its own, so [`with_client_policy`](Self::with_client_policy) does
    /// not go with this. The closure
    /// runs on the executor, where no timeout can interrupt it, so it must not
    /// block. A verifier that says it [blocks] runs on another thread,
    /// whichever constructor built the policy.
    ///
    /// [blocks]: straumr_tls::tls::CertificateVerifier::blocks
    pub fn custom(
        make: impl Fn(&ReferenceName, &AlpnOffer) -> io::Result<ClientConfig> + Send + Sync + 'static,
    ) -> Self {
        Self::of(Source::Factory(straumr_base::Shared::new(Arc::new(make))))
    }
    /// Which versions, groups, suites and signatures to permit, in place of
    /// [`ClientPolicy::public`]: [`ClientPolicy::private`] for a server of our own, or either
    /// one narrowed. It also has the rule for the keys of certificate authorities,
    /// [`ClientPolicy::issuers`].
    ///
    ///
    /// # Errors
    /// [`TlsSetupError::PolicyBesideFactory`] beside [`custom`](Self::custom), whatever the
    /// policy says.
    pub fn with_client_policy(mut self, policy: ClientPolicy) -> Result<Self, TlsSetupError> {
        match &mut self.source {
            Source::Configured(_, client) | Source::Trust(_, client) => {
                *client = policy;
                self.compiled = Arc::default();
            }
            Source::Factory(_) => return Err(TlsSetupError::PolicyBesideFactory),
            Source::Disabled => {}
        }
        Ok(self)
    }
    /// Set to false only to reach TLS 1.2 servers that predate RFC 7627.
    /// Such a session cannot export keying material. Applies over
    /// whatever the configuration says, for every constructor. The private profile does not
    /// permit it.
    pub fn require_extended_master_secret(self, required: bool) -> Self {
        self.override_settings(|settings| settings.ems = Some(required))
    }
    /// Overrides the TLS entropy source for any trust policy.
    pub fn with_entropy(self, entropy: straumr_base::entropy::SharedEntropy) -> Self {
        self.override_settings(|settings| settings.entropy = Some(entropy))
    }

    /// The time by the calendar that certificates are judged by, for any trust policy, also for
    /// the configurations of a factory. Trust that
    /// [fixes a time](straumr_tls::tls::RootTrust::verification_time) of its own keeps that.
    pub fn with_clock(
        self,
        clock: straumr_base::Shared<dyn straumr_base::time::WallClock>,
    ) -> Self {
        self.override_settings(|settings| settings.clock = Some(clock))
    }

    fn override_settings(mut self, change: impl FnOnce(&mut Overrides)) -> Self {
        if !matches!(self.source, Source::Disabled) {
            self.compiled = Arc::default();
            change(self.overrides.get_or_insert_default());
        }
        self
    }

    /// Build the client session for a server name, offering these ALPN
    /// protocols, before anything is dialled for it. The policy can be unusable
    /// or this host can fail to prepare the session.
    ///
    /// A factory chooses the configuration. The requested name always comes from the dialer.
    /// A factory may offer fewer protocols, or none. One that offers another is
    /// [`TlsSetupError::UnofferedProtocol`], whichever the server would have chosen. A client identity
    /// whose signature the caller would have to provide by hand is
    /// [`TlsSetupError::ManualSigner`], since the
    /// drivers have nobody to ask. One with a `HandshakeSigner` is fine.
    pub async fn client(&self, target: TlsTarget) -> Result<TlsSession, TlsSetupError> {
        // A factory can fail with an error about the certificate of somebody else.
        let config = self.config(&target).await?;
        config
            .check_automatic_signing()
            .map_err(TlsSetupError::ManualSigner)?;
        let asked = |p: &Vec<u8>| target.offer.names().contains(p);
        if !config.alpn_protocols().iter().all(asked) {
            return Err(TlsSetupError::UnofferedProtocol);
        }
        Connection::client(&config)
            .map(TlsSession)
            .map_err(TlsSetupError::Session)
    }
    /// Run the client handshake over a futures-io stream. A verifier that
    /// blocks runs off the executor. Apply the deadline to the whole future. The end of the
    /// stream comes as [`TlsSession::open`] says.
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin + Send>(
        &self,
        io: S,
        name: &str,
        offer: &[&[u8]],
    ) -> io::Result<TlsStream<S>> {
        self.client(self.checked_target(name, offer.iter().copied())?)
            .await?
            .open(io)
            .await
    }
    async fn config(
        &self,
        target: &TlsTarget,
    ) -> Result<straumr_tls::tls::ClientTarget, TlsSetupError> {
        let TlsTarget { name, offer } = target;
        let compile = |policy: &ClientPolicy, trust| {
            self.compiled.get_or_init(|| {
                self.overridden(ClientConfig::builder(policy.clone(), trust))
                    .build()
            })
        };
        let base = match &self.source {
            Source::Disabled => {
                return Err(TlsSetupError::TlsDisabled);
            }
            Source::Factory(make) => {
                let config = make(name, offer).map_err(TlsSetupError::Factory)?;
                let config = if let Some(settings) = &self.overrides {
                    config
                        .with_runtime(
                            settings.ems,
                            settings.entropy.clone(),
                            settings.clock.clone(),
                        )
                        .map_err(unusable)?
                } else {
                    config
                };
                return Ok(config.with_server_name(name.clone()));
            }
            Source::Configured(cache, policy) => {
                // A failed load is retryable. Keep the wait outside initialization.
                match self.compiled.get() {
                    Some(base) => base,
                    None => {
                        let roots = cache.load().await.map_err(TlsSetupError::roots)?;
                        compile(
                            policy,
                            Trust::roots(roots).map_err(TlsSetupError::EmptyRoots)?,
                        )
                    }
                }
            }
            Source::Trust(trust, policy) => compile(policy, trust.clone()),
        };
        let base = base.as_ref().map_err(|error| unusable(error.clone()))?;
        base.with_alpn(offer.clone())
            .map(|config| config.with_server_name(name.clone()))
            .map_err(|e| unusable(straumr_tls::tls::ConfigError::Http2Baseline(e)))
    }

    fn overridden<T>(&self, mut builder: ClientConfigBuilder<T>) -> ClientConfigBuilder<T> {
        let Some(Overrides {
            ems,
            entropy,
            clock,
        }) = &self.overrides
        else {
            return builder;
        };
        if let Some(required) = *ems {
            builder = builder.require_extended_master_secret(required);
        }
        if let Some(entropy) = entropy {
            builder = builder.rng(entropy.clone());
        }
        if let Some(clock) = clock {
            builder = builder.clock(clock.clone());
        }
        builder
    }
}
/// A failure before any handshake. A factory's I/O belongs to the factory.
pub enum TlsSetupError {
    PolicyBesideFactory,
    TlsDisabled,
    UnofferedProtocol,
    EmptyRoots(straumr_tls::tls::EmptyRoots),
    ManualSigner(straumr_tls::tls::ManualSigner),
    Config(straumr_tls::tls::ConfigError),
    Roots(straumr_pki::RootsError),
    Worker(io::Error),
    Factory(io::Error),
    Session(straumr_tls::tls::Error),
}
/// Whose failure prevented a dial. A factory and its causes belong to
/// the policy. Only the root loader itself can report a worker refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsSetupFault {
    Policy,
    Worker(straumr_tls::TlsWorkerFault),
    Local,
}
impl TlsSetupFault {
    /// For a connector reporting this failure to its client.
    pub fn io_kind(self) -> io::ErrorKind {
        match self {
            Self::Policy => io::ErrorKind::InvalidInput,
            Self::Worker(why) => why.io_kind(),
            Self::Local => io::ErrorKind::Other,
        }
    }
}
// The loader chooses the cause. RootsError forwards either the I/O error
// itself or a skip with that error as its source. Installed roots can be
// enabled by another crate even when dial did not request them.
fn root_shortage(error: &straumr_pki::RootsError) -> bool {
    use std::error::Error;
    error
        .source()
        .and_then(|cause| {
            cause
                .downcast_ref::<io::Error>()
                .or_else(|| cause.source()?.downcast_ref())
        })
        .is_some_and(straumr_host::failure::exhausted)
}

impl TlsSetupError {
    pub fn fault(&self) -> TlsSetupFault {
        use straumr_tls::TlsWorkerFault;
        match self {
            Self::Roots(error) if root_shortage(error) => TlsSetupFault::Local,
            Self::Worker(error) => TlsSetupFault::Worker(if crate::offload::refused(error) {
                TlsWorkerFault::Capacity
            } else {
                TlsWorkerFault::Failure
            }),
            Self::Session(error) => {
                TlsWorkerFault::of(error).map_or(TlsSetupFault::Local, TlsSetupFault::Worker)
            }
            Self::PolicyBesideFactory
            | Self::TlsDisabled
            | Self::UnofferedProtocol
            | Self::EmptyRoots(_)
            | Self::ManualSigner(_)
            | Self::Config(_)
            | Self::Roots(_)
            | Self::Factory(_) => TlsSetupFault::Policy,
        }
    }

    /// Only a failure of this session, never TLS of the factory itself.
    pub fn tls(&self) -> Option<&straumr_tls::tls::Error> {
        if let Self::Session(error) = self {
            Some(error)
        } else {
            None
        }
    }

    fn roots(error: io::Error) -> Self {
        match error.downcast() {
            Ok(e) => Self::Roots(e),
            Err(e) => Self::Worker(e),
        }
    }
}
impl fmt::Display for TlsSetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PolicyBesideFactory => {
                "a client policy cannot be set beside a factory of TLS configurations"
            }
            Self::TlsDisabled => "this client makes no TLS connections",
            Self::UnofferedProtocol => "the TLS configuration offers an unrequested protocol",
            Self::EmptyRoots(_) => "empty TLS trust store",
            Self::ManualSigner(_) => "TLS identity requires manual signing",
            Self::Config(_) => "invalid TLS settings",
            Self::Roots(_) => "could not load trust roots",
            Self::Worker(_) => "root loader failed",
            Self::Factory(_) => "TLS factory failed",
            Self::Session(_) => "could not create TLS session",
        })
    }
}
impl fmt::Debug for TlsSetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyBesideFactory => f.write_str("PolicyBesideFactory"),
            Self::TlsDisabled => f.write_str("TlsDisabled"),
            Self::UnofferedProtocol => f.write_str("UnofferedProtocol"),
            Self::Worker(e) => f
                .debug_tuple("Worker")
                .field(&straumr_base::Shown::new(e))
                .finish(),
            Self::Factory(e) => f
                .debug_tuple("Factory")
                .field(&straumr_base::Shown::new(e))
                .finish(),
            Self::EmptyRoots(e) => e.fmt(f),
            Self::ManualSigner(e) => e.fmt(f),
            Self::Config(e) => e.fmt(f),
            Self::Roots(e) => e.fmt(f),
            Self::Session(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for TlsSetupError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Worker(e) | Self::Factory(e) => Some(e),
            Self::EmptyRoots(e) => Some(e),
            Self::ManualSigner(e) => Some(e),
            Self::Config(e) => Some(e),
            Self::Roots(e) => Some(e),
            Self::Session(e) => Some(e),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for TlsSetupError {}
impl From<TlsSetupError> for io::Error {
    fn from(e: TlsSetupError) -> Self {
        match e {
            TlsSetupError::Worker(e) | TlsSetupError::Factory(e) => e,
            TlsSetupError::Roots(e) => e.into(),
            TlsSetupError::Session(e) => e.into_io(),
            e => Self::new(io::ErrorKind::InvalidInput, e),
        }
    }
}

/// A client session before its handshake, from [`TlsPolicy::client`]. It offers no
/// ALPN protocol but those asked for, so the server can choose no other.
pub struct TlsSession(Connection);
impl fmt::Debug for TlsSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsSession(..)")
    }
}
impl TlsSession {
    /// Run the handshake over a futures-io stream. A verifier that blocks runs off
    /// the executor. Apply the deadline to the whole future. A failure is about
    /// this stream and its peer.
    ///
    /// The stream gives its end as soon as the peer has said goodbye. A connection that waits to be used again is so known to
    /// be over at once, also if the peer takes nothing any more. Before TLS 1.3 the peer is owed an
    /// answer, which can still be on its way then: close the stream and do not only drop it.
    pub async fn open<S: AsyncRead + AsyncWrite + Unpin + Send>(
        self,
        io: S,
    ) -> io::Result<TlsStream<S>> {
        TlsStream::new_futures(io, self.0)
            .await
            .map_err(straumr_tls::StreamError::into_io)
    }
    /// The bare session, for another driver such as `TlsStream::new_async` over a
    /// tokio stream.
    pub fn into_connection(self) -> Connection {
        self.0
    }
}

fn unusable(e: straumr_tls::tls::ConfigError) -> TlsSetupError {
    TlsSetupError::Config(e)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "blocking")]
    use std::{net::TcpListener, sync::mpsc, thread};
    use straumr_base::time::UnixSecond;
    use straumr_pki::x509::{Certificate, Time, Validity};
    #[cfg(feature = "blocking")]
    use straumr_tls::tls::{
        AlertDescription, CertificateVerifier, Error, PeerCertificates, ServerConfig, ServerPolicy,
        VerifierError,
    };
    use straumr_tls::tls::{Identity, SigningKey};

    fn unchecked() -> Trust {
        Trust::dangerously_accept_invalid_certificates()
    }

    /// One that nobody here has a certificate of.
    fn root_store() -> RootCertStore {
        let valid = Validity::new(
            Time::from_unix(UnixSecond::new(0)),
            Time::from_unix(UnixSecond::new(1 << 32)),
        )
        .unwrap();
        let (root, _) = Certificate::loopback_server(&valid, &[]).unwrap();
        let mut roots = RootCertStore::new();
        roots.add_der(root.to_der()).unwrap();
        roots
    }

    fn a_root() -> Trust {
        Trust::roots(root_store()).unwrap()
    }

    /// Also with one that has got other settings since. A policy of its own loads for itself.
    #[test]
    fn clones_share_the_roots() {
        let policy = TlsPolicy::default();
        let clone = policy.clone().require_extended_master_secret(true);
        futures_lite::future::block_on(async {
            let load = || Ok(RootCertStore::new());
            let Source::Configured(first, _) = &policy.source else {
                panic!()
            };
            let Source::Configured(second, _) = &clone.source else {
                panic!()
            };
            assert!(Arc::ptr_eq(first, second));
            first.get(load).await.unwrap();
            let again = || panic!("already loaded");
            second.get(again).await.unwrap();
            let failed = || Err(straumr_pki::RootsError::NoSource);
            let Source::Configured(cache, _) = TlsPolicy::default().source else {
                panic!()
            };
            let other = cache.get(failed).await;
            assert!(other.is_err());
        });
    }

    /// Nothing is looked for or asked, whatever else was set, and a client can still be made.
    #[test]
    fn a_policy_without_tls_says_so_before_a_dial() {
        let deferred = TlsPolicy::custom(|_, _| panic!("factory must wait for a target"));
        deferred.check_required().unwrap();
        assert!(deferred.uses_factory());
        let off = TlsPolicy::disabled();
        assert!(off.check_required().is_err());
        for policy in [off.clone(), off.require_extended_master_secret(false)] {
            assert!(policy.overrides.is_none());
            assert!(matches!(
                policy.target("", &[]),
                Err(TlsSetupError::TlsDisabled)
            ));
            policy.check().unwrap();
            futures_lite::future::block_on(policy.preload()).unwrap();
            let session = futures_lite::future::block_on(policy.client(TlsTarget::new(
                ReferenceName::parse("a.test").unwrap(),
                AlpnOffer::default(),
            )));
            let error = session.unwrap_err();
            assert!(matches!(error, TlsSetupError::TlsDisabled));
        }
    }

    /// Without a file being read. The roots may be missing, and that is not said here.
    #[test]
    fn settings_are_checked_before_the_roots_are_loaded() {
        use straumr_tls::tls::{ConfigError, PolicySetting};
        let lazy = TlsPolicy::default()
            .with_client_policy(ClientPolicy::private())
            .unwrap();
        lazy.check().unwrap();
        let error = lazy.require_extended_master_secret(false).check();
        let error = error.unwrap_err();
        let setting = PolicySetting::ExtendedMasterSecret;
        assert_eq!(
            std::error::Error::source(&error).unwrap().downcast_ref(),
            Some(&ConfigError::NotInProfile(setting))
        );
    }

    #[cfg(feature = "blocking")]
    fn refusal(e: &io::Error) -> Option<AlertDescription> {
        Some(Error::of(e)?.certificate()?.alert())
    }

    /// Takes as long as it takes the executor to notice.
    #[cfg(feature = "blocking")]
    struct Slow {
        asked: async_channel::Sender<mpsc::Sender<()>>,
        verdict: Result<(), AlertDescription>,
    }
    #[cfg(feature = "blocking")]
    impl CertificateVerifier for Slow {
        fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
            let (reply, noticed) = mpsc::channel();
            self.asked
                .try_send(reply)
                .map_err(|_| VerifierError::unavailable("nobody asks"))?;
            noticed
                .recv_timeout(straumr_test_wait::patience())
                .map_err(VerifierError::unavailable)?;
            Ok(self.verdict?)
        }
        fn blocks(&self) -> bool {
            true
        }
    }

    #[cfg(feature = "blocking")]
    async fn dial(address: std::net::SocketAddr) -> crate::socket::Socket {
        use crate::{Cutoff, Driver, socket};
        let long = Cutoff::after(
            Driver::Blocking.try_clock().unwrap(),
            straumr_base::time::Timeout::Off,
        );
        let observer = socket::DialWaitObserver::default();
        socket::DialContext::new(socket::DialOptions::default())
            .dial(
                vec![address].try_into().unwrap(),
                Driver::Blocking,
                &long,
                &observer,
            )
            .await
            .unwrap()
    }

    #[cfg(feature = "blocking")]
    fn connect(
        policy: &TlsPolicy,
        offer: &[&[u8]],
        also: impl Future<Output = ()>,
    ) -> (io::Result<TlsStream<crate::socket::Socket>>, io::Result<()>) {
        // Short-lived, or macOS has more against it than a root it does not
        // know: a server certificate may last 825 days there.
        let valid = straumr_test_tls::recent_validity();
        let (cert, key) = Certificate::loopback_server(&valid, &[]).unwrap();
        let server = ServerConfig::builder(
            ServerPolicy::public(),
            Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap(),
        )
        .alpn(vec![b"h2".to_vec()])
        .build()
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let socket = straumr_test_host::Peer::accept(&listener, straumr_test_wait::patience());
            straumr_tls::TlsStream::new(socket, Connection::server(&server))
                .map(|_| ())
                .map_err(straumr_tls::StreamError::into_io)
        });
        let client = futures_lite::future::block_on(futures_lite::future::or(
            // By its own wakes, and not by those of the other one.
            straumr_test_wait::when_woken(async {
                let io = dial(address).await;
                policy.connect(io, "127.0.0.1", offer).await
            }),
            async {
                also.await;
                futures_lite::future::pending().await
            },
        ));
        (client, peer.join().unwrap())
    }

    #[test]
    fn custom_factory_cannot_change_the_peer() {
        let policy = TlsPolicy::custom(|_, _| {
            ClientConfig::builder(ClientPolicy::public(), unchecked())
                .build()
                .map_err(io::Error::other)
        });
        for policy in [policy.clone(), policy.require_extended_master_secret(true)] {
            for name in ["a.test", "b.test", "A.TEST."] {
                let target = futures_lite::future::block_on(
                    policy.config(&policy.target(name, &[]).unwrap()),
                )
                .unwrap();
                assert_eq!(
                    target.server_name(),
                    Some(&straumr_pki::ReferenceName::parse(name).unwrap())
                );
            }
        }
    }

    /// Known before there is a peer, whatever that would have chosen.
    #[test]
    fn custom_factory_cannot_expand_the_callers_offer() {
        const H1: &[u8] = straumr_tls::ALPN_HTTP_11;
        for (given, allowed) in [
            (&[][..], true),
            (&[H1], true),
            (&[b"h2"], false),
            (&[H1, b"h2"], false),
        ] as [(&[&[u8]], bool); 4]
        {
            let given: Vec<_> = given.iter().map(|p| p.to_vec()).collect();
            let policy = TlsPolicy::custom(move |_, offer| {
                assert_eq!(offer.names(), &[H1]);
                ClientConfig::builder(
                    ClientPolicy::public(),
                    Trust::dangerously_accept_invalid_certificates(),
                )
                .alpn(given.clone())
                .build()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
            });
            // The settings of the policy come on top.
            for policy in [policy.clone(), policy.require_extended_master_secret(true)] {
                let session = policy.client(
                    policy
                        .target("a.test", &[crate::HttpProtocol::Http1])
                        .unwrap(),
                );
                let error = futures_lite::future::block_on(session).err();
                assert_eq!(error.is_none(), allowed);
                if let Some(error) = error {
                    assert!(matches!(error, TlsSetupError::UnofferedProtocol));
                }
            }
        }
    }

    /// Whether the server would have asked for the certificate or not, nobody could sign.
    #[test]
    fn a_key_that_nobody_can_ask_is_refused_before_there_is_a_peer() {
        use straumr_tls::tls::{HandshakeSigner, LocalSigner};
        let valid = Validity::new(
            Time::from_unix(UnixSecond::new(0)),
            Time::from_unix(UnixSecond::new(1 << 32)),
        )
        .unwrap();
        let (cert, key) = Certificate::loopback_server(&valid, &[]).unwrap();
        let chain = vec![cert.to_der().to_vec()];
        let signer = LocalSigner::new(SigningKey::Ecdsa(key.clone())).unwrap();
        let manual = SigningKey::External {
            schemes: signer.schemes(),
        };
        for (identity, refused) in [
            (Identity::new(chain.clone(), manual), true),
            (
                Identity::with_signer(chain.clone(), Arc::new(signer)),
                false,
            ),
            (Identity::new(chain, SigningKey::Ecdsa(key)), false),
        ] {
            let identity = identity.unwrap();
            let policy = TlsPolicy::custom(move |_, _| {
                let config = ClientConfig::builder(ClientPolicy::public(), unchecked());
                config
                    .identity(identity.clone())
                    .build()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
            });
            for policy in [policy.clone(), policy.require_extended_master_secret(true)] {
                let session = futures_lite::future::block_on(policy.client(TlsTarget::new(
                    ReferenceName::parse("a.test").unwrap(),
                    AlpnOffer::default(),
                )));
                let error = session.err();
                assert_eq!(error.is_some(), refused);
                if let Some(error) = error {
                    assert!(matches!(error, TlsSetupError::ManualSigner(_)));
                }
            }
        }
    }

    #[test]
    #[cfg(feature = "blocking")]
    fn blocking_verifier_leaves_the_executor_alone() {
        for verdict in [Ok(()), Err(AlertDescription::UnknownCa)] {
            let (asked, questions) = async_channel::unbounded();
            let slow = Arc::new(Slow { asked, verdict });
            // Built with `custom`: the verifier alone says it blocks.
            let policy = TlsPolicy::custom(move |_, _| {
                ClientConfig::builder(
                    ClientPolicy::public(),
                    Trust::platform_verifier(std::sync::Arc::<Slow>::clone(&slow)),
                )
                .build()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
            });
            let (client, server) = connect(&policy, &[], async move {
                // Only runs while the handshake is waiting.
                while let Ok(reply) = questions.recv().await {
                    reply.send(()).unwrap();
                }
            });
            match verdict {
                Ok(()) => {
                    client.unwrap();
                    server.unwrap();
                }
                Err(alert) => {
                    let e = client.unwrap_err();
                    assert_eq!(refusal(&e), Some(alert), "{e:?}");
                    let told = server.unwrap_err();
                    let told = told.get_ref().unwrap().downcast_ref::<Error>();
                    assert_eq!(told, Some(&Error::AlertReceived(alert)));
                }
            }
        }
    }

    #[test]
    fn factory_overrides_keep_one_key_log_announcement_per_build() {
        use straumr_tls::model::TlsRole;
        use straumr_tls::telemetry::Event;
        let policy = TlsPolicy::custom(|_, _| {
            ClientConfig::builder(ClientPolicy::public(), unchecked())
                .key_log(Arc::new(straumr_tls::tls::WriterKeyLog::new(io::sink())))
                .build()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
        })
        .require_extended_master_secret(false);
        let ((), events) = straumr_diagnostics::gather(|| {
            for name in ["a.test", "b.test"] {
                let config = futures_lite::future::block_on(
                    policy.config(&policy.target(name, &[]).unwrap()),
                )
                .unwrap();
                assert!(config.logs_keys());
                assert!(!config.requires_extended_master_secret());
            }
        });
        assert_eq!(
            events,
            [Event::TlsKeyLogEnabled {
                role: TlsRole::Client
            }; 2]
        );
    }

    #[test]
    fn configured_roots_compile_once_across_clones() {
        futures_lite::future::block_on(async {
            let policy = TlsPolicy::default();
            let Source::Configured(cache, _) = &policy.source else {
                panic!()
            };
            cache.get(|| Ok(root_store())).await.unwrap();
            let clone = policy.clone();
            let first = policy
                .config(&policy.target("a.test", &[]).unwrap())
                .await
                .unwrap();
            let next = clone
                .config(
                    &clone
                        .target("b.test", &[crate::HttpProtocol::Http2])
                        .unwrap(),
                )
                .await
                .unwrap();
            assert!(std::ptr::eq(first.offer(), next.offer()));
            assert_ne!(first.server_name(), next.server_name());
            assert!(first.alpn_protocols().is_empty());
            assert_eq!(next.alpn_protocols(), [b"h2".as_slice()]);
        });
    }

    #[test]
    fn compiled_policy_survives_a_change_of_destination_but_not_of_settings() {
        use futures_lite::future::block_on;
        let policy = TlsPolicy::with_trust(a_root());
        let clone = policy.clone();
        let first = block_on(
            policy.config(
                &policy
                    .target("a.test", &[crate::HttpProtocol::Http2])
                    .unwrap(),
            ),
        )
        .unwrap();
        let next = block_on(clone.config(&clone.target("b.test", &[]).unwrap())).unwrap();
        assert!(std::ptr::eq(first.offer(), next.offer()));
        assert_ne!(first.server_name(), next.server_name());
        assert_eq!(first.alpn_protocols(), [b"h2".as_slice()]);
        assert!(next.alpn_protocols().is_empty());
        let lax = clone.require_extended_master_secret(false);
        let changed = block_on(lax.config(&lax.target("b.test", &[]).unwrap())).unwrap();
        assert!(!changed.requires_extended_master_secret());
        assert!(next.requires_extended_master_secret());
        let narrow = policy
            .with_client_policy(ClientPolicy::public().no_256_bit_key_exchange())
            .unwrap();
        assert!(
            block_on(
                narrow.config(
                    &narrow
                        .target("a.test", &[crate::HttpProtocol::Http2])
                        .unwrap()
                )
            )
            .is_ok()
        );
        assert!(block_on(narrow.config(&narrow.target("a.test", &[]).unwrap())).is_ok());
    }

    #[test]
    fn a_failed_first_draw_belongs_to_this_host() {
        use straumr_base::entropy::{EntropyError, EntropySource};
        struct Empty;
        impl EntropySource for Empty {
            fn try_fill(&self, _: &mut [u8]) -> Result<(), EntropyError> {
                Err(EntropyError::Unavailable)
            }
        }
        let policy = TlsPolicy::with_trust(unchecked())
            .with_entropy(straumr_base::entropy::SharedEntropy::new(Empty));
        let target = policy.target("example.com", &[]).unwrap();
        let failure = futures_lite::future::block_on(policy.client(target))
            .err()
            .unwrap();
        assert_eq!(failure.fault(), TlsSetupFault::Local);
        let error = crate::ConnectError::setup(failure);
        assert_eq!(error.kind(), crate::ErrorKind::Local(crate::LocalKind::Tls));
        let Some((TlsPeer::Origin, cause)) = error.tls() else {
            panic!("missing TLS evidence");
        };
        assert!(matches!(cause, straumr_tls::tls::Error::Entropy(_)));
        assert_eq!(
            crate::TlsFault::of(&cause.clone().into_io()),
            crate::TlsFault::Local
        );
        let factory = TlsSetupError::Factory(cause.clone().into_io());
        assert_eq!(factory.fault(), TlsSetupFault::Policy);
        assert!(factory.tls().is_none());
    }

    #[test]
    fn entropy_alone_reaches_built_in_and_factory_configurations() {
        let entropy: straumr_base::entropy::SharedEntropy =
            straumr_base::entropy::SharedEntropy::default();
        for policy in [
            TlsPolicy::with_trust(a_root()),
            TlsPolicy::custom(|_, _| {
                ClientConfig::builder(ClientPolicy::public(), unchecked())
                    .build()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
            }),
        ] {
            let policy = policy.with_entropy(entropy.clone());
            let config = futures_lite::future::block_on(
                policy.config(&policy.target("example.com", &[]).unwrap()),
            )
            .unwrap();
            assert!(config.entropy_source() == &entropy);
        }
    }

    /// The switch reaches the configuration whichever constructor built the
    /// policy, and a policy that never set it leaves the configuration alone.
    /// What the setting does in a TLS 1.2 handshake is straumr-tls's to test.
    #[test]
    fn extended_master_secret_switch_reaches_every_config() {
        let lax = |b: bool| {
            ClientConfig::builder(ClientPolicy::public(), unchecked())
                .require_extended_master_secret(b)
                .build()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
        };
        let ems = |policy: &TlsPolicy| {
            futures_lite::future::block_on(
                policy.config(&policy.target("example.com", &[]).unwrap()),
            )
            .unwrap()
            .requires_extended_master_secret()
        };
        let roots = || TlsPolicy::with_trust(a_root());
        assert!(ems(&roots()));
        assert!(!ems(&roots().require_extended_master_secret(false)));
        assert!(!ems(&TlsPolicy::with_trust(
            Trust::dangerously_accept_invalid_certificates()
        )
        .require_extended_master_secret(false)));
        assert!(!ems(&TlsPolicy::custom(move |_, _| lax(false))));
        assert!(ems(
            &TlsPolicy::custom(move |_, _| lax(false)).require_extended_master_secret(true)
        ));
    }

    /// The rule of the client policy reaches a handshake whomever is trusted, and that of a
    /// factory stays through everything that can be set over it.
    #[test]
    #[cfg(feature = "blocking")]
    fn dial_propagates_issuer_policy_through_trust_and_factory_settings() {
        use straumr_base::entropy::OsRng;
        use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
        use straumr_pki::{
            CertificateReason, IssuerPolicy,
            issue::{Issuer, Profile},
            x509::{CertSigner, DistinguishedName},
        };
        let key = |curve| EcdsaPrivateKey::try_generate(curve, &mut OsRng).unwrap();
        let valid = straumr_test_tls::recent_validity();
        let name = DistinguishedName::common_name;
        // An authority with a P-256 key, and a server below it.
        let (authority, leaf) = (key(CurveId::P256), key(CurveId::P256));
        let signer = CertSigner::Ecdsa(&authority);
        let root = Issuer::self_signed(
            signer,
            Profile::new(
                &name("ca"),
                &signer.public_key(),
                &valid,
                1,
                straumr_pki::x509::DeclaredRole::Ca { path_len: None },
            ),
        )
        .unwrap();
        let cert = Issuer::from_certificate(&root, signer)
            .unwrap()
            .issue(
                Profile::new(
                    &name("a.test"),
                    &straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf.public_key()),
                    &valid,
                    2,
                    straumr_pki::x509::DeclaredRole::EndEntity,
                )
                .with_names(&straumr_pki::x509::GeneralName::hosts(["a.test"]).unwrap())
                .unwrap(),
            )
            .unwrap();
        let mut roots = RootCertStore::new();
        roots.add_der(root.to_der()).unwrap();
        let server = ServerConfig::builder(
            ServerPolicy::public(),
            Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(leaf)).unwrap(),
        )
        .build()
        .unwrap();
        let strict = {
            let roots = roots.clone();
            TlsPolicy::custom(move |_, _| {
                let policy = ClientPolicy::public().issuers(IssuerPolicy::refuse_p256());
                let trust = Trust::roots(roots.clone()).unwrap();
                let config = ClientConfig::builder(policy, trust);
                config
                    .build()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
            })
        };
        let given = TlsPolicy::with_trust(Trust::roots(roots).unwrap());
        let refuse = |policy: &TlsPolicy| {
            let rule = IssuerPolicy::refuse_p256();
            let client = ClientPolicy::public().issuers(rule);
            policy.clone().with_client_policy(client).unwrap()
        };
        let rebuilt = strict
            .clone()
            .require_extended_master_secret(false)
            .with_entropy(straumr_base::entropy::SharedEntropy::default())
            .with_clock(straumr_base::Shared::new(Arc::new(
                straumr_host::SystemClock,
            )));
        let cases = [
            (refuse(&given), true),
            (given, false),
            (rebuilt, true),
            (strict, true),
            (
                refuse(&TlsPolicy::with_trust(
                    Trust::dangerously_accept_invalid_certificates(),
                )),
                false,
            ),
        ];
        let expected = cases.each_ref().map(|(_, refused)| *refused);
        let mut refusals = expected.into_iter();
        let (done, completed) = mpsc::channel();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = straumr_test_host::Server::serial(listener, move |socket| {
            let refused = refusals.next().expect("unexpected extra handshake");
            let result = TlsStream::new(socket, Connection::server(&server));
            if refused {
                let error = result.unwrap_err();
                assert_eq!(
                    Error::of(&error),
                    Some(&Error::AlertReceived(AlertDescription::BadCertificate))
                );
            } else {
                result.unwrap();
            }
            done.send(()).unwrap();
        });
        for (policy, refused) in cases {
            let result = futures_lite::future::block_on(async {
                let io = dial(peer.address()).await;
                policy.connect(io, "a.test", &[]).await
            });
            let reason = result.err().map(|e| {
                let error = Error::of(&e).unwrap().certificate().unwrap();
                error.reason().clone()
            });
            assert_eq!(reason, refused.then_some(CertificateReason::P256Issuer));
        }
        // Join even if a client assertion unwinds, before the receiver goes away.
        drop(peer);
        assert_eq!(completed.into_iter().count(), expected.len());
    }

    /// The policy reaches the configuration whichever constructor built the rest.
    #[test]
    fn a_client_policy_goes_with_every_trust_but_a_factorys() {
        use straumr_tls::tls::{ConfigError, NamedGroup, PolicySetting};
        let config = |policy: &TlsPolicy| {
            futures_lite::future::block_on(
                policy.config(
                    &policy
                        .target("a.test", &[crate::HttpProtocol::Http2])
                        .unwrap(),
                ),
            )
        };
        let roots = || TlsPolicy::with_trust(a_root());
        let public = ClientPolicy::public().offer().unwrap();
        let hybrid = [NamedGroup::X25519MlKem768, NamedGroup::Secp384r1MlKem1024];
        for policy in [
            roots(),
            TlsPolicy::with_trust(Trust::dangerously_accept_invalid_certificates()),
        ] {
            assert_eq!(config(&policy).unwrap().offer().groups(), public.groups());
            let narrow = policy
                .with_client_policy(ClientPolicy::public().hybrid_only())
                .unwrap();
            assert_eq!(config(&narrow).unwrap().offer().groups(), hybrid);
        }
        #[cfg(feature = "system-trust")]
        straumr_test_support::on_test_machine(
            "tls::tests::a_client_policy_goes_with_every_trust_but_a_factorys",
            |machine| {
                let policy = TlsPolicy::with_trust(Trust::system(&straumr_test_tls::test_trust!(
                    machine,
                    []
                )));
                assert_eq!(config(&policy).unwrap().offer().groups(), public.groups());
                let narrow = policy
                    .with_client_policy(ClientPolicy::public().hybrid_only())
                    .unwrap();
                assert_eq!(config(&narrow).unwrap().offer().groups(), hybrid);
            },
        );
        let private = roots().with_client_policy(ClientPolicy::private()).unwrap();
        let setting = |policy: &TlsPolicy| {
            let error = config(policy).err().unwrap();
            match error {
                TlsSetupError::Config(ConfigError::NotInProfile(setting)) => setting,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(
            config(&private).unwrap().offer().groups(),
            [NamedGroup::Secp384r1MlKem1024]
        );
        assert_eq!(
            setting(&private.require_extended_master_secret(false)),
            PolicySetting::ExtendedMasterSecret
        );
        let unchecked = TlsPolicy::with_trust(Trust::dangerously_accept_invalid_certificates());
        assert_eq!(
            setting(
                &unchecked
                    .with_client_policy(ClientPolicy::private())
                    .unwrap()
            ),
            PolicySetting::UncheckedCertificates
        );

        // Not even the policy that the factory uses, and it is not asked.
        let custom = TlsPolicy::custom(|_, _| panic!("the factory was asked"));
        let error = custom
            .with_client_policy(ClientPolicy::public())
            .unwrap_err();
        assert!(matches!(error, TlsSetupError::PolicyBesideFactory));
    }

    #[cfg(feature = "system-trust")]
    #[test]
    #[cfg(feature = "blocking")]
    fn system_trust_refuses_a_stranger() {
        straumr_test_support::on_test_machine(
            "tls::tests::system_trust_refuses_a_stranger",
            |machine| {
                let trust = straumr_test_tls::test_trust!(machine, []);
                let (client, _) =
                    connect(&TlsPolicy::with_trust(Trust::system(&trust)), &[], async {});
                let e = client.unwrap_err();
                assert_eq!(refusal(&e), Some(AlertDescription::UnknownCa));
            },
        );
    }
}
