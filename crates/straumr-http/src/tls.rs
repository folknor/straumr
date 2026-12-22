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
use straumr_tls::tls::{Config, Connection, RootCertStore};

/// Whose TLS an error is about. A connection can have both: TLS with an `https`
/// proxy, and inside of it that with the origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsPeer {
    Origin,
    Proxy,
}

type ConfiguredRoots = Result<RootCertStore, Arc<io::Error>>;

type Make = dyn Fn(&str, &[&[u8]]) -> io::Result<Config> + Send + Sync;
/// How a TLS peer is authenticated. The default trusts the root sets that
/// are compiled in, see the `webpki-roots` and `native-roots` features and
/// [`RootCertStore::configured`]. The first lookup caches its configured roots or its error for this policy and
/// its clones.
#[derive(Clone, Default)]
pub struct TlsPolicy {
    make: Option<Arc<Make>>,
    configured: Arc<async_lock::Mutex<Option<ConfiguredRoots>>>,
    /// Overrides what the configuration says about Extended Master Secret.
    ems: Option<bool>,
    entropy: Option<Arc<dyn straumr_tls::tls::EntropySource>>,
    clock: Option<Arc<dyn straumr_tls::tls::Clock>>,
    issuers: Option<straumr_tls::tls::IssuerPolicy>,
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
        RootCertStore::configured().map(Self::with_roots)
    }

    /// Trust exactly these roots.
    pub fn with_roots(roots: RootCertStore) -> Self {
        Self::custom(move |name, offer| {
            Config::builder()
                .roots(roots.clone())
                .server_name(name)
                .alpn(alpn(offer))
                .build()
                .map_err(unusable)
        })
    }
    /// Trust what this machine trusts: the system itself decides on Windows and
    /// macOS, the installed root bundle counts elsewhere. A system that decides
    /// can take its time, so there the handshake runs on the blocking pool. A
    /// timeout ends the wait for it, not the decision.
    #[cfg(feature = "system-trust")]
    pub fn with_system_trust(trust: straumr_tls::SystemTrust) -> Self {
        Self::custom(move |name, offer| {
            Config::builder()
                .system_trust(&trust)
                .server_name(name)
                .alpn(alpn(offer))
                .build()
                .map_err(unusable)
        })
    }
    /// Accept any certificate, which lets anyone on the path read and change
    /// the traffic.
    pub fn dangerously_accept_invalid_certificates() -> Self {
        Self::custom(|name, offer| {
            Config::builder()
                .server_name(name)
                .alpn(alpn(offer))
                .dangerously_accept_invalid_certificates()
                .build()
                .map_err(unusable)
        })
    }
    /// Build the configuration for a server name and the ALPN protocols to
    /// offer. Use this for a client identity or another verifier. The closure
    /// runs on the executor, where no timeout can interrupt it, so it must not
    /// block. A verifier that says it [blocks] runs on the blocking pool,
    /// whichever constructor built the policy.
    ///
    /// [blocks]: straumr_tls::tls::CertificateVerifier::blocks
    pub fn custom(
        make: impl Fn(&str, &[&[u8]]) -> io::Result<Config> + Send + Sync + 'static,
    ) -> Self {
        Self {
            make: Some(Arc::new(make)),
            ..Self::default()
        }
    }
    /// Set to false only to reach TLS 1.2 servers that predate RFC 7627.
    /// Such a session cannot resume or export keying material. Applies over
    /// whatever the configuration says, for every constructor.
    pub fn require_extended_master_secret(self, required: bool) -> Self {
        Self {
            ems: Some(required),
            ..self
        }
    }
    /// Overrides the TLS entropy source for any trust policy.
    pub fn with_entropy(mut self, entropy: Arc<dyn straumr_tls::tls::EntropySource>) -> Self {
        self.entropy = Some(entropy);
        self
    }

    /// Overrides the TLS certificate clock for any trust policy.
    pub fn with_clock(mut self, clock: Arc<dyn straumr_tls::tls::Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Which keys the authorities above a peer's certificate may have, whatever the
    /// configuration says, for every constructor. See
    /// [`IssuerPolicy`](straumr_tls::tls::IssuerPolicy).
    ///
    /// A verifier of the caller's own that cannot say which path it accepted fails
    /// with a policy that refuses anything, before a dial. If no certificate is
    /// verified, neither are the authorities.
    pub fn with_issuer_policy(mut self, policy: straumr_tls::tls::IssuerPolicy) -> Self {
        self.issuers = Some(policy);
        self
    }

    /// Build the client session for a server name, offering these ALPN
    /// protocols, before anything is dialled for it: whatever fails here is a
    /// setting that cannot be used, and no peer's fault.
    ///
    /// A factory may offer fewer protocols, or none. One that offers another is
    /// [`UnofferedProtocol`], whichever the server would have chosen.
    pub async fn client(&self, name: &str, offer: &[&[u8]]) -> io::Result<TlsSession> {
        let session = async {
            let config = self.config(name, offer).await?;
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
    async fn config(&self, name: &str, offer: &[&[u8]]) -> io::Result<Config> {
        let config = if let Some(make) = &self.make {
            make(name, offer)?
        } else {
            let mut cache = self.configured.lock().await;
            let roots = if let Some(roots) = cache.as_ref() {
                roots
            } else {
                let roots = crate::offload::run(RootCertStore::configured)
                    .await
                    .map_err(Arc::new);
                cache.insert(roots)
            };
            let roots = roots
                .as_ref()
                .map_err(|error| io::Error::new(error.kind(), Arc::clone(error)))?;
            Config::builder()
                .roots(roots.clone())
                .server_name(name)
                .alpn(alpn(offer))
                .build()
                .map_err(unusable)?
        };
        if self.ems.is_none()
            && self.entropy.is_none()
            && self.clock.is_none()
            && self.issuers.is_none()
        {
            return Ok(config);
        }
        let mut builder = config.to_builder();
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
            builder = builder.issuer_policy(issuers.clone());
        }
        builder.build().map_err(unusable)
    }
}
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
        net::{TcpListener, TcpStream},
        sync::mpsc,
        thread,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };
    use straumr_tls::{
        tls::{
            AlertDescription, CertificateVerifier, Error, PeerCertificates, SigningKey,
            VerifierError,
        },
        x509::{Certificate, Time, Validity},
    };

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

    fn connect(
        policy: &TlsPolicy,
        offer: &[&[u8]],
        also: impl Future<Output = ()>,
    ) -> (
        io::Result<TlsStream<async_io::Async<TcpStream>>>,
        io::Result<()>,
    ) {
        // Short-lived, or macOS has more against it than a root it does not
        // know: a server certificate may last 825 days there.
        let day = Duration::from_secs(24 * 60 * 60);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let [from, to] = [now - day, now + day * 90].map(|at| Time::from_unix(at.as_secs()));
        let valid = Validity::new(from, to);
        let (cert, key) = Certificate::loopback_server(&valid, &[]).unwrap();
        let server = Config::builder()
            .os_rng()
            .alpn(vec![b"h2".to_vec()])
            .identity(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key))
            .build()
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let socket = listener.accept().unwrap().0;
            socket
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            straumr_tls::TlsStream::new(socket, Connection::server(&server).unwrap()).map(|_| ())
        });
        let client = futures_lite::future::block_on(futures_lite::future::or(
            async {
                let io = async_io::Async::<TcpStream>::connect(address)
                    .await
                    .unwrap();
                policy.connect(io, "127.0.0.1", offer).await
            },
            async {
                also.await;
                futures_lite::future::pending().await
            },
        ));
        (client, peer.join().unwrap())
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
                Config::builder()
                    .os_rng()
                    .server_name(name)
                    .alpn(given.clone())
                    .dangerously_accept_invalid_certificates()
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

    #[test]
    fn blocking_verifier_leaves_the_executor_alone() {
        for verdict in [Ok(()), Err(AlertDescription::UnknownCa)] {
            let (asked, questions) = async_channel::unbounded();
            let slow = Arc::new(Slow { asked, verdict });
            // Built with `custom`: the verifier alone says it blocks.
            let policy = TlsPolicy::custom(move |name, _| {
                Config::builder()
                    .os_rng()
                    .server_name(name)
                    .platform_verifier(std::sync::Arc::<Slow>::clone(&slow))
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
            Config::builder()
                .os_rng()
                .require_extended_master_secret(b)
                .build()
                .map_err(unusable)
        };
        let ems = |policy: &TlsPolicy| {
            futures_lite::future::block_on(policy.config("example.com", &[]))
                .unwrap()
                .requires_extended_master_secret()
        };
        let roots = || TlsPolicy::with_roots(RootCertStore::new());
        assert!(ems(&roots()));
        assert!(!ems(&roots().require_extended_master_secret(false)));
        assert!(!ems(&TlsPolicy::dangerously_accept_invalid_certificates()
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
        use straumr_tls::{
            ec::{BoxedEcdsaPrivateKey, CurveId},
            rng::OsRng,
            tls::{CertificateReason, IssuerPolicy},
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
            &straumr_tls::x509::AnyPublicKey::Ecdsa(leaf.public_key()),
            &valid,
            2,
            false,
            &["a.test"],
        )
        .unwrap();
        let mut roots = RootCertStore::new();
        roots.add_der(root.to_der().to_vec()).unwrap();
        let server = Config::builder()
            .os_rng()
            .identity(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(leaf))
            .build()
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                drop(straumr_tls::TlsStream::new(
                    socket,
                    Connection::server(&server).unwrap(),
                ));
            }
        });
        let strict = {
            let roots = roots.clone();
            TlsPolicy::custom(move |name, _| {
                let config = Config::builder().os_rng().roots(roots.clone());
                let config = config.issuer_policy(IssuerPolicy::refuse_p256());
                config.server_name(name).build().map_err(unusable)
            })
        };
        let given = TlsPolicy::with_roots(roots);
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
                refuse(&TlsPolicy::dangerously_accept_invalid_certificates()),
                false,
            ),
        ] {
            let result = futures_lite::future::block_on(async {
                let io = async_io::Async::<TcpStream>::connect(address)
                    .await
                    .unwrap();
                policy.connect(io, "a.test", &[]).await
            });
            let reason = result.err().map(|e| {
                let error = Error::of(&e).unwrap().certificate().unwrap();
                error.reason().clone()
            });
            assert_eq!(reason, refused.then_some(CertificateReason::P256Issuer));
        }
    }

    #[cfg(feature = "system-trust")]
    #[test]
    fn system_trust_refuses_a_stranger() {
        let trust = straumr_tls::SystemTrust::new().unwrap();
        let (client, _) = connect(&TlsPolicy::with_system_trust(trust), &[], async {});
        let e = client.unwrap_err();
        assert_eq!(refusal(&e), Some(AlertDescription::UnknownCa));
    }
}
