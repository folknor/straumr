//! How TLS peers are authenticated, for the proxy and for the origin. The
//! stream itself is straumr-tls's, which speaks tokio and futures-io alike.
//!
//! The HTTP drivers share this policy with the proxy and WebSocket dialers.
//! It lives here because lazy root loading uses the driver's blocking pool
//! and connect reports HTTP diagnostics and enforces the offered ALPN list.
//! The TLS crate owns trust configuration and certificate verification.
use futures_lite::{AsyncRead, AsyncWrite};
use std::{fmt, io, sync::Arc};
pub use straumr_tls::TlsStream;
use straumr_tls::tls::{
    ClientConfig, ClientConfigBuilder, ClientPolicy, Connection, IssuerPolicy, NoTrustYet,
    RootCertStore, Trust,
};

/// Whose TLS an error is about. A connection can have both: TLS with an `https`
/// proxy, and inside of it that with the origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsPeer {
    Origin,
    Proxy,
    /// The server that straumr-proxy asked for a PAC script, before there was a
    /// connection to anybody else. No connector declares it for a transport.
    PacServer,
}

type Make = dyn Fn(&str, &[&[u8]]) -> io::Result<ClientConfig> + Send + Sync;

/// Where the configuration comes from, and with it who is trusted.
#[derive(Clone, Default)]
enum Source {
    /// [`RootCertStore::configured`], once it is needed.
    #[default]
    Configured,
    Trust(Trust),
    /// All of it is the caller's.
    Factory(Arc<Make>),
    /// There is to be no TLS.
    Disabled,
}
/// How a TLS peer is authenticated. The default trusts the root sets that
/// are compiled in, see the `webpki-roots` and `native-roots` features and
/// [`RootCertStore::configured`]. This policy and its clones share the first successful
/// load. After a failure the next lookup tries again.
#[derive(Clone, Default)]
pub struct TlsPolicy {
    source: Source,
    /// Not set is the public profile, and a factory's own policy.
    client: Option<ClientPolicy>,
    configured: Arc<async_lock::Mutex<Option<RootCertStore>>>,
    /// Overrides what the configuration says about Extended Master Secret.
    ems: Option<bool>,
    entropy: Option<Arc<dyn straumr_crypto::rng::EntropySource>>,
    clock: Option<Arc<dyn straumr_time::WallClock>>,
    issuers: Option<IssuerPolicy>,
}
impl fmt::Debug for TlsPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsPolicy(..)")
    }
}
fn alpn(offer: &[&[u8]]) -> Vec<Vec<u8>> {
    offer.iter().map(|p| p.to_vec()).collect()
}
impl TlsPolicy {
    /// Load the configured roots now and report any configuration error.
    pub fn configured() -> io::Result<Self> {
        let trust = Trust::roots(RootCertStore::configured()?).map_err(unusable)?;
        Ok(Self::with_trust(trust))
    }

    /// Load lazy roots into the cache shared with clones before serving requests.
    /// A custom factory still runs only for an actual server name and offer.
    pub async fn preload(&self) -> io::Result<()> {
        self.check()?;
        if matches!(self.source, Source::Configured) {
            self.configured_roots(RootCertStore::configured).await?;
        }
        Ok(())
    }

    /// Check static settings without reading files or invoking a factory.
    pub fn check(&self) -> io::Result<()> {
        let settings = self.overridden(self.settings());
        let checked = match &self.source {
            Source::Disabled => return Ok(()),
            Source::Factory(_) => return self.check_factory(),
            // Root loading is deferred until preload or the first TLS request.
            Source::Configured => settings.check(),
            Source::Trust(trust) => settings.trust(trust.clone()).check(),
        };
        checked.map_err(unusable)
    }

    fn settings(&self) -> ClientConfigBuilder<NoTrustYet> {
        ClientConfig::builder_without_trust(self.client.clone().unwrap_or_default())
    }

    fn check_factory(&self) -> io::Result<()> {
        if self.client.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                PolicyBesideFactory,
            ));
        }
        Ok(())
    }

    /// Decide about peers as `trust` says: by roots of the caller's, by what this machine
    /// trusts (`Trust::system`), or by a verifier. A verifier that [blocks], and the system
    /// of Windows and macOS does, can take its time, so there the bytes of the handshake are fed
    /// on another thread. A timeout ends the wait for it, not the decision, and the process has a
    /// [limit](straumr_tls::VerifierLimit) on decisions that nobody waits for.
    ///
    /// ```
    /// use straumr_http::tls::TlsPolicy;
    /// use straumr_tls::tls::{ConfigError, RootCertStore, Trust};
    /// fn private(root: &str) -> Result<TlsPolicy, Box<dyn std::error::Error>> {
    ///     let mut roots = RootCertStore::new();
    ///     roots.add_pem(root)?;
    ///     Ok(TlsPolicy::with_trust(Trust::roots(roots)?))
    /// }
    /// ```
    ///
    /// [blocks]: straumr_tls::tls::CertificateVerifier::blocks
    pub fn with_trust(trust: Trust) -> Self {
        Self::of(Source::Trust(trust))
    }
    /// Make no TLS connection, for a program that goes on without certificates. It fails
    /// with [`TlsDisabled`] before anything is dialled, whatever else is set here, and
    /// [`check`](Self::check) finds nothing wrong with it.
    pub fn disabled() -> Self {
        Self::of(Source::Disabled)
    }
    fn of(source: Source) -> Self {
        Self {
            source,
            ..Self::default()
        }
    }
    /// Build the configuration for a server name and the ALPN protocols to
    /// offer. Use this for a client identity or a verifier beside the trust. What it returns has to
    /// name that server, or it is refused with [`WrongServerName`] before a dial. It has a
    /// [`ClientPolicy`] of its own, so [`with_client_policy`](Self::with_client_policy) does
    /// not go with this. The closure
    /// runs on the executor, where no timeout can interrupt it, so it must not
    /// block. A verifier that says it [blocks] runs on another thread,
    /// whichever constructor built the policy.
    ///
    /// [blocks]: straumr_tls::tls::CertificateVerifier::blocks
    pub fn custom(
        make: impl Fn(&str, &[&[u8]]) -> io::Result<ClientConfig> + Send + Sync + 'static,
    ) -> Self {
        Self::of(Source::Factory(Arc::new(make)))
    }
    /// Which versions, groups, suites and signatures to permit, in place of
    /// [`ClientPolicy::public`]: [`ClientPolicy::private`] for a server of our own, or either
    /// one narrowed.
    ///
    /// Beside [`custom`](Self::custom) this is refused before a dial with
    /// [`PolicyBesideFactory`], whatever the policy says.
    pub fn with_client_policy(mut self, policy: ClientPolicy) -> Self {
        self.client = Some(policy);
        self
    }
    /// Set to false only to reach TLS 1.2 servers that predate RFC 7627.
    /// Such a session cannot export keying material. Applies over
    /// whatever the configuration says, for every constructor. The private profile does not
    /// permit it.
    pub fn require_extended_master_secret(self, required: bool) -> Self {
        Self {
            ems: Some(required),
            ..self
        }
    }
    /// Overrides the TLS entropy source for any trust policy.
    pub fn with_entropy(mut self, entropy: Arc<dyn straumr_crypto::rng::EntropySource>) -> Self {
        self.entropy = Some(entropy);
        self
    }

    /// The time by the calendar that certificates are judged by, for any trust policy.
    pub fn with_clock(mut self, clock: Arc<dyn straumr_time::WallClock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Which keys the authorities above a peer's certificate may have, whatever the
    /// configuration or the client policy says, for every constructor. See
    /// [`ClientPolicy::issuers`]. A factory still has to come up with a configuration that can
    /// be built without this.
    ///
    /// A verifier of the caller's own that cannot say which path it accepted fails
    /// with a policy that refuses anything, before a dial. If no certificate is
    /// verified, neither are the authorities.
    pub fn with_issuer_policy(mut self, policy: IssuerPolicy) -> Self {
        self.issuers = Some(policy);
        self
    }

    /// Build the client session for a server name, offering these ALPN
    /// protocols, before anything is dialled for it: whatever fails here is a
    /// setting that cannot be used, and no peer's fault.
    ///
    /// A factory must configure the requested server name. A mismatch or
    /// omission is [`WrongServerName`].
    /// A factory may offer fewer protocols, or none. One that offers another is
    /// [`UnofferedProtocol`], whichever the server would have chosen. A client identity
    /// whose signature the caller would have to provide by hand is
    /// [`ConfigError::ManualSigner`](straumr_tls::tls::ConfigError::ManualSigner), since the
    /// drivers have nobody to ask. One with a `HandshakeSigner` is fine.
    pub async fn client(&self, name: &str, offer: &[&[u8]]) -> io::Result<TlsSession> {
        let session = async {
            let config = self.config(name, offer).await?;
            if matches!(self.source, Source::Factory(_)) {
                let expected = straumr_tls::tls::ReferenceName::parse(name)
                    .ok_or_else(|| unusable(straumr_tls::tls::ConfigError::InvalidServerName))?;
                if config.server_name() != Some(&expected) {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, WrongServerName));
                }
            }
            config.check_automatic_signing().map_err(unusable)?;
            let asked = |p: &Vec<u8>| offer.contains(&p.as_slice());
            if !config.alpn_protocols().iter().all(asked) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    UnofferedProtocol,
                ));
            }
            Connection::client(&config).map(TlsSession).map_err(invalid)
        };
        // A factory can fail with an error about the certificate of somebody else.
        session
            .await
            .inspect_err(|error| report_failure(false, error))
    }
    /// Run the client handshake over a futures-io stream. A verifier that
    /// blocks runs off the executor. Apply the deadline to the whole future.
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin + Send>(
        &self,
        io: S,
        name: &str,
        offer: &[&[u8]],
    ) -> io::Result<TlsStream<S>> {
        self.client(name, offer).await?.open(io).await
    }
    async fn config(&self, name: &str, offer: &[&[u8]]) -> io::Result<ClientConfig> {
        let ours = |trust| {
            let settings = self.settings().server_name(name).alpn(alpn(offer));
            settings.trust(trust)
        };
        let builder = match &self.source {
            Source::Factory(make) => {
                self.check_factory()?;
                let config = make(name, offer)?;
                if !self.overrides() {
                    return Ok(config);
                }
                config.to_builder()
            }
            Source::Configured => {
                let roots = self.configured_roots(RootCertStore::configured).await?;
                ours(Trust::roots(roots).map_err(unusable)?)
            }
            Source::Trust(trust) => ours(trust.clone()),
            Source::Disabled => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, TlsDisabled));
            }
        };
        // Built once with everything in it: a rule can be what makes the rest possible.
        self.overridden(builder).build().map_err(unusable)
    }

    async fn configured_roots(
        &self,
        load: impl FnOnce() -> io::Result<RootCertStore> + Send + 'static,
    ) -> io::Result<RootCertStore> {
        let mut cache = self.configured.lock_arc().await;
        if let Some(roots) = cache.as_ref() {
            return Ok(roots.clone());
        }
        // The lock goes with the work, which puts the roots there itself. If only its
        // caller did, a load that takes longer than any caller has would be lost each
        // time, and begun again by the next.
        crate::offload::run(move || Ok(cache.insert(load()?).clone())).await
    }

    fn overrides(&self) -> bool {
        self.ems.is_some()
            || self.entropy.is_some()
            || self.clock.is_some()
            || self.issuers.is_some()
    }

    fn overridden<T>(&self, mut builder: ClientConfigBuilder<T>) -> ClientConfigBuilder<T> {
        if let Some(required) = self.ems {
            builder = builder.require_extended_master_secret(required);
        }
        if let Some(entropy) = &self.entropy {
            builder = builder.rng(Arc::clone(entropy));
        }
        if let Some(clock) = &self.clock {
            builder = builder.clock(Arc::clone(clock));
        }
        if let Some(issuers) = &self.issuers {
            builder = builder.issuers(issuers.clone());
        }
        builder
    }
}
/// A [`TlsPolicy`] has both a factory, from [`TlsPolicy::custom`], and a
/// [`ClientPolicy`]. The configurations of the factory have one of their own, which nothing can
/// replace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyBesideFactory;
impl fmt::Display for PolicyBesideFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a client policy cannot be set beside a factory of TLS configurations")
    }
}
impl std::error::Error for PolicyBesideFactory {}

/// A TLS connection was asked for under [`TlsPolicy::disabled`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsDisabled;
impl fmt::Display for TlsDisabled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("this client makes no TLS connections")
    }
}
impl std::error::Error for TlsDisabled {}

/// The configuration returned by a factory does not identify the requested peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrongServerName;
impl fmt::Display for WrongServerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the TLS configuration does not name the requested server")
    }
}
impl std::error::Error for WrongServerName {}

/// The factory of a [`TlsPolicy`] offers an ALPN protocol that it was not asked
/// for, so the server could choose one that nobody here speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnofferedProtocol;
impl fmt::Display for UnofferedProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the TLS configuration offers an ALPN protocol that was not asked for")
    }
}
impl std::error::Error for UnofferedProtocol {}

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
    pub async fn open<S: AsyncRead + AsyncWrite + Unpin + Send>(
        self,
        io: S,
    ) -> io::Result<TlsStream<S>> {
        TlsStream::new_futures(io, self.0)
            .await
            .inspect_err(|error| {
                let refused = straumr_tls::tls::Error::of(error)
                    .is_some_and(|error| error.certificate().is_some());
                report_failure(refused, error);
            })
    }
    /// The bare session, for another driver such as `TlsStream::new_async` over a
    /// tokio stream.
    pub fn into_connection(self) -> Connection {
        self.0
    }
}

fn report_failure(certificate: bool, error: &io::Error) {
    straumr_diagnostics::report!(straumr_diagnostics::Event::HttpTlsFailed {
        certificate,
        kind: error.kind(),
    });
}

fn unusable(e: straumr_tls::tls::ConfigError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, e)
}

fn invalid(e: straumr_tls::tls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

#[cfg(all(test, feature = "blocking"))]
mod tests {
    use super::*;
    use std::{
        net::TcpListener,
        sync::mpsc,
        thread,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };
    use straumr_tls::{
        tls::{
            AlertDescription, CertificateVerifier, Error, Identity, PeerCertificates, ServerConfig,
            ServerPolicy, SigningKey, VerifierError,
        },
        x509::{Certificate, Time, Validity},
    };

    #[test]
    fn clones_retry_failed_root_loads_and_share_success() {
        futures_lite::future::block_on(async {
            let policy = TlsPolicy::default();
            let other = policy.clone();
            let failed = policy
                .configured_roots(|| Err(io::ErrorKind::Interrupted.into()))
                .await;
            assert_eq!(failed.err().unwrap().kind(), io::ErrorKind::Interrupted);
            other
                .configured_roots(|| Ok(RootCertStore::new()))
                .await
                .unwrap();
            policy
                .configured_roots(|| panic!("already loaded"))
                .await
                .unwrap();
        });
    }

    /// A load that takes longer than any caller has. All of them give up, and what it
    /// comes to is there for the next.
    #[test]
    fn a_root_load_outlives_the_callers_that_gave_up_on_it() {
        use futures_lite::future::{block_on, poll_once};
        let policy = TlsPolicy::default();
        let (started, has_started) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let load = move || {
            started.send(()).unwrap();
            released.recv().unwrap();
            Ok(RootCertStore::new())
        };
        let again = || panic!("a second load");
        block_on(async {
            let mut first = Box::pin(policy.configured_roots(load));
            assert!(poll_once(&mut first).await.is_none());
            has_started.recv().unwrap();
            drop(first);
            let mut second = Box::pin(policy.configured_roots(again));
            assert!(poll_once(&mut second).await.is_none());
            drop(second);
            release.send(()).unwrap();
            policy.configured_roots(again).await.unwrap();
        });
    }

    #[cfg(feature = "system-trust")]
    mod trust {
        use straumr_tls::SystemTrust;

        include!("../../straumr-tls/tests/support/trust.rs");
    }

    fn unchecked() -> Trust {
        Trust::dangerously_accept_invalid_certificates()
    }

    /// One that nobody here has a certificate of.
    fn a_root() -> Trust {
        let valid = Validity::new(Time::from_unix(0), Time::from_unix(1 << 32));
        let (root, _) = Certificate::loopback_server(&valid, &[]).unwrap();
        let mut roots = RootCertStore::new();
        roots.add_der(root.to_der().to_vec()).unwrap();
        Trust::roots(roots).unwrap()
    }

    /// Nothing is looked for or asked, whatever else was set, and a client can still be made.
    #[test]
    fn a_policy_without_tls_says_so_before_a_dial() {
        let off = TlsPolicy::disabled();
        for policy in [off.clone(), off.require_extended_master_secret(false)] {
            policy.check().unwrap();
            futures_lite::future::block_on(policy.preload()).unwrap();
            let session = futures_lite::future::block_on(policy.client("a.test", &[]));
            let error = session.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(error.get_ref().unwrap().is::<TlsDisabled>());
        }
    }

    /// Without a file being read. The roots may be missing, and that is not said here.
    #[test]
    fn settings_are_checked_before_the_roots_are_loaded() {
        use straumr_tls::tls::{ConfigError, PolicySetting};
        let lazy = TlsPolicy::default().with_client_policy(ClientPolicy::private());
        lazy.check().unwrap();
        let error = lazy.require_extended_master_secret(false).check();
        let error = error.unwrap_err();
        let setting = PolicySetting::ExtendedMasterSecret;
        assert_eq!(
            error.get_ref().unwrap().downcast_ref(),
            Some(&ConfigError::NotInProfile(setting))
        );
    }

    fn refusal(e: &io::Error) -> Option<AlertDescription> {
        Some(Error::of(e)?.certificate()?.alert())
    }

    /// Takes as long as it takes the executor to notice.
    struct Slow {
        asked: async_channel::Sender<mpsc::Sender<()>>,
        verdict: Result<(), AlertDescription>,
    }
    impl CertificateVerifier for Slow {
        fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
            let (reply, noticed) = mpsc::channel();
            self.asked
                .try_send(reply)
                .map_err(|_| VerifierError::unavailable("nobody asks"))?;
            noticed
                .recv_timeout(Duration::from_secs(20))
                .map_err(VerifierError::unavailable)?;
            Ok(self.verdict?)
        }
        fn blocks(&self) -> bool {
            true
        }
    }

    async fn dial(address: std::net::SocketAddr) -> crate::socket::Socket {
        use crate::{Cutoff, Driver, socket};
        let long = Cutoff::after(Driver::Blocking.clock(), Duration::MAX);
        let waits = socket::Waits::default();
        socket::DialOptions::default()
            .dial(vec![address], Driver::Blocking, &long, &waits)
            .await
            .unwrap()
    }

    fn connect(
        policy: &TlsPolicy,
        offer: &[&[u8]],
        also: impl Future<Output = ()>,
    ) -> (io::Result<TlsStream<crate::socket::Socket>>, io::Result<()>) {
        // Short-lived, or macOS has more against it than a root it does not
        // know: a server certificate may last 825 days there.
        let day = Duration::from_secs(24 * 60 * 60);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let [from, to] = [now - day, now + day * 90].map(|at| Time::from_unix(at.as_secs()));
        let valid = Validity::new(from, to);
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
            let socket = straumr_test_support::Peer::accept(&listener, Duration::from_secs(30));
            straumr_tls::TlsStream::new(socket, Connection::server(&server)).map(|_| ())
        });
        let client = futures_lite::future::block_on(futures_lite::future::or(
            async {
                let io = dial(address).await;
                policy.connect(io, "127.0.0.1", offer).await
            },
            async {
                also.await;
                futures_lite::future::pending().await
            },
        ));
        (client, peer.join().unwrap())
    }

    #[test]
    fn custom_factory_cannot_change_the_peer() {
        for given in [None, Some("b.test"), Some("A.TEST.")] {
            let policy = TlsPolicy::custom(move |_, _| {
                let mut builder = ClientConfig::builder(ClientPolicy::public(), unchecked());
                if let Some(name) = given {
                    builder = builder.server_name(name);
                }
                builder.build().map_err(unusable)
            });
            for policy in [policy.clone(), policy.require_extended_master_secret(true)] {
                let session = futures_lite::future::block_on(policy.client("a.test", &[]));
                if given == Some("A.TEST.") {
                    session.unwrap();
                } else {
                    let error = session.unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                    assert!(error.get_ref().unwrap().is::<WrongServerName>());
                }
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
            let policy = TlsPolicy::custom(move |name, offer| {
                assert_eq!(offer, &[H1]);
                ClientConfig::builder(
                    ClientPolicy::public(),
                    Trust::dangerously_accept_invalid_certificates(),
                )
                .server_name(name)
                .alpn(given.clone())
                .build()
                .map_err(unusable)
            });
            // The settings of the policy come on top.
            for policy in [policy.clone(), policy.require_extended_master_secret(true)] {
                let session = policy.client("a.test", &[H1]);
                let error = futures_lite::future::block_on(session).err();
                assert_eq!(error.is_none(), allowed);
                if let Some(error) = error {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                    assert!(error.get_ref().unwrap().is::<UnofferedProtocol>());
                }
            }
        }
    }

    /// Whether the server would have asked for the certificate or not, nobody could sign.
    #[test]
    fn a_key_that_nobody_can_ask_is_refused_before_there_is_a_peer() {
        use straumr_tls::tls::{ConfigError, HandshakeSigner, LocalSigner};
        let valid = Validity::new(Time::from_unix(0), Time::from_unix(1 << 32));
        let (cert, key) = Certificate::loopback_server(&valid, &[]).unwrap();
        let chain = vec![cert.to_der().to_vec()];
        let signer = LocalSigner::new(SigningKey::Ecdsa(key.clone()));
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
            let policy = TlsPolicy::custom(move |name, _| {
                let config =
                    ClientConfig::builder(ClientPolicy::public(), unchecked()).server_name(name);
                config.identity(identity.clone()).build().map_err(unusable)
            });
            for policy in [policy.clone(), policy.require_extended_master_secret(true)] {
                let session = futures_lite::future::block_on(policy.client("a.test", &[]));
                let error = session.err();
                assert_eq!(error.is_some(), refused);
                if let Some(error) = error {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                    let cause = error.get_ref().unwrap().downcast_ref();
                    assert_eq!(cause, Some(&ConfigError::ManualSigner));
                }
            }
        }
    }

    #[test]
    fn blocking_verifier_leaves_the_executor_alone() {
        for verdict in [Ok(()), Err(AlertDescription::UnknownCa)] {
            let (asked, questions) = async_channel::unbounded();
            let slow = Arc::new(Slow { asked, verdict });
            // Built with `custom`: the verifier alone says it blocks.
            let policy = TlsPolicy::custom(move |name, _| {
                ClientConfig::builder(
                    ClientPolicy::public(),
                    Trust::platform_verifier(std::sync::Arc::<Slow>::clone(&slow)),
                )
                .server_name(name)
                .build()
                .map_err(unusable)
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

    /// The switch reaches the configuration whichever constructor built the
    /// policy, and a policy that never set it leaves the configuration alone.
    /// What the setting does in a TLS 1.2 handshake is straumr-tls's to test.
    #[test]
    fn extended_master_secret_switch_reaches_every_config() {
        let lax = |b: bool| {
            ClientConfig::builder(ClientPolicy::public(), unchecked())
                .require_extended_master_secret(b)
                .build()
                .map_err(unusable)
        };
        let ems = |policy: &TlsPolicy| {
            futures_lite::future::block_on(policy.config("example.com", &[]))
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

    /// The override reaches a handshake whichever constructor built the policy, and
    /// a policy without one leaves alone what a factory chose.
    #[test]
    fn issuers_are_judged_by_the_override_or_else_the_configuration() {
        use straumr_crypto::{
            ec::{BoxedEcdsaPrivateKey, CurveId},
            rng::OsRng,
        };
        use straumr_tls::{
            tls::CertificateReason,
            x509::{CertSigner, DistinguishedName},
        };
        let key = |curve| BoxedEcdsaPrivateKey::try_generate(curve, &mut OsRng).unwrap();
        let day = Duration::from_secs(24 * 60 * 60);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let [from, to] = [now - day, now + day * 90].map(|at| Time::from_unix(at.as_secs()));
        let valid = Validity::new(from, to);
        let name = DistinguishedName::common_name;
        // An authority with a P-256 key, and a server below it.
        let (authority, leaf) = (key(CurveId::P256), key(CurveId::P256));
        let signer = CertSigner::Ecdsa(&authority);
        let root =
            Certificate::self_signed_general(&signer, &name("ca"), &valid, 1, true, &[]).unwrap();
        let cert = Certificate::issue_general(
            &signer,
            &name("ca"),
            &name("a.test"),
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf.public_key()),
            &valid,
            2,
            false,
            &["a.test"],
        )
        .unwrap();
        let mut roots = RootCertStore::new();
        roots.add_der(root.to_der().to_vec()).unwrap();
        let server = ServerConfig::builder(
            ServerPolicy::public(),
            Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(leaf)).unwrap(),
        )
        .build()
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                drop(straumr_tls::TlsStream::new(
                    socket,
                    Connection::server(&server),
                ));
            }
        });
        let strict = {
            let roots = roots.clone();
            TlsPolicy::custom(move |name, _| {
                let config = ClientConfig::builder(
                    ClientPolicy::public(),
                    Trust::roots(roots.clone()).unwrap(),
                );
                let config = config.issuers(IssuerPolicy::refuse_p256());
                config.server_name(name).build().map_err(unusable)
            })
        };
        let given = TlsPolicy::with_trust(Trust::roots(roots).unwrap());
        let refuse = |policy: &TlsPolicy| {
            policy
                .clone()
                .with_issuer_policy(IssuerPolicy::refuse_p256())
        };
        for (policy, refused) in [
            (refuse(&given), true),
            (given, false),
            (
                strict
                    .clone()
                    .with_issuer_policy(IssuerPolicy::accept_p256()),
                false,
            ),
            (strict, true),
            (
                refuse(&TlsPolicy::with_trust(
                    Trust::dangerously_accept_invalid_certificates(),
                )),
                false,
            ),
        ] {
            let result = futures_lite::future::block_on(async {
                let io = dial(address).await;
                policy.connect(io, "a.test", &[]).await
            });
            let reason = result.err().map(|e| {
                let error = Error::of(&e).unwrap().certificate().unwrap();
                error.reason().clone()
            });
            assert_eq!(reason, refused.then_some(CertificateReason::P256Issuer));
        }
    }

    /// The policy reaches the configuration whichever constructor built the rest, with a rule
    /// for issuers that only the final policy can be built with.
    #[test]
    fn a_client_policy_goes_with_every_trust_but_a_factorys() {
        use straumr_tls::tls::{ConfigError, NamedGroup, PolicySetting};
        let config =
            |policy: &TlsPolicy| futures_lite::future::block_on(policy.config("a.test", &[b"h2"]));
        let roots = || TlsPolicy::with_trust(a_root());
        let hybrid = [NamedGroup::X25519MlKem768];
        for policy in [
            roots(),
            TlsPolicy::with_trust(Trust::dangerously_accept_invalid_certificates()),
        ] {
            assert_eq!(config(&policy).unwrap().offer().groups.len(), 4);
            let narrow = policy.with_client_policy(ClientPolicy::public().hybrid_only());
            assert_eq!(config(&narrow).unwrap().offer().groups, hybrid);
        }
        #[cfg(feature = "system-trust")]
        straumr_test_support::on_test_machine(|| {
            let policy = TlsPolicy::with_trust(Trust::system(&trust::test_trust([])));
            assert_eq!(config(&policy).unwrap().offer().groups.len(), 4);
            let narrow = policy.with_client_policy(ClientPolicy::public().hybrid_only());
            assert_eq!(config(&narrow).unwrap().offer().groups, hybrid);
        });
        // The rule in the policy cannot be used, and the one set beside it can.
        let private = ClientPolicy::private().issuers(IssuerPolicy::accept_p256());
        let private = roots().with_client_policy(private);
        let setting = |policy: &TlsPolicy| {
            let error = config(policy).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            match error.get_ref().unwrap().downcast_ref() {
                Some(ConfigError::NotInProfile(setting)) => *setting,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(setting(&private), PolicySetting::Issuers);
        let private = private.with_issuer_policy(IssuerPolicy::refuse_p256());
        assert_eq!(config(&private).unwrap().offer().groups, hybrid);
        assert_eq!(
            setting(&private.require_extended_master_secret(false)),
            PolicySetting::ExtendedMasterSecret
        );
        let unchecked = TlsPolicy::with_trust(Trust::dangerously_accept_invalid_certificates());
        assert_eq!(
            setting(&unchecked.with_client_policy(ClientPolicy::private())),
            PolicySetting::UncheckedCertificates
        );

        // Not even the policy that the factory uses, and it is not asked.
        let custom = TlsPolicy::custom(|_, _| panic!("the factory was asked"));
        let both = custom.with_client_policy(ClientPolicy::public());
        let error = futures_lite::future::block_on(both.client("a.test", &[])).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.get_ref().unwrap().is::<PolicyBesideFactory>());
    }

    #[cfg(feature = "system-trust")]
    #[test]
    fn system_trust_refuses_a_stranger() {
        straumr_test_support::on_test_machine(|| {
            let trust = trust::test_trust([]);
            let (client, _) = connect(&TlsPolicy::with_trust(Trust::system(&trust)), &[], async {});
            let e = client.unwrap_err();
            assert_eq!(refusal(&e), Some(AlertDescription::UnknownCa));
        });
    }
}
