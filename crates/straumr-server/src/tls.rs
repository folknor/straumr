//! HTTPS for every listener, over straumr-tls.
//!
//! An [`Identity`] is a certificate chain and its key, loaded from PEM or DER
//! or generated on the spot. An [`Acceptor`] serves it, and every clone of it
//! sees a later [`Acceptor::set_identity`].
//!
//! ```no_run
//! use straumr_server::{Response, blocking::{BodyError, Config, Decision, Server}};
//! use straumr_server::tls::{Acceptor, Identity};
//!
//! let identity = Identity::self_signed(&["localhost", "::1"])?;
//! print!("{}", identity.certificate_pem());
//! let server = Server::bind("127.0.0.1:8443", Config::default())?
//!     .with_tls(Acceptor::new(identity)?);
//! server.serve(|_| -> Decision<fn(Result<Vec<u8>, BodyError>) -> Response> {
//!     Decision::Respond(Response::text(straumr_server::FinalStatus::OK, "hello over TLS\n"))
//! })?;
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! The handshake runs on the connection's own thread or task, after admission
//! and under the server's handshake timeout. Handlers find the negotiated
//! [`Info`] in `blocking::Context::tls` or `web::ContextInfo::tls`.
//!
//! The server answers ALPN with `http/1.1`. A client that offers only other
//! protocols is refused, and one that offers none is served. Connections close
//! with a close_notify alert. A peer that cuts the transport without one is
//! reported as [`std::io::ErrorKind::UnexpectedEof`], and a response this side
//! had to abandon is never followed by the alert, so the client can tell.
use std::{
    error::Error,
    io,
    net::TcpStream,
    sync::{Arc, PoisonError, RwLock},
    time::{Duration, Instant},
};
/// The TLS crate, for [`Config`](straumr_tls::tls::Config) and its types.
pub use straumr_tls;
use straumr_tls::{
    der::{pem_decode, pem_encode},
    ec::BoxedEcdsaPrivateKey,
    rng::{CryptoRng, OsRng, RngCore},
    rsa::BoxedRsaPrivateKey,
    tls::{self, Config, ConfigBuilder, Connection, ProtocolVersion, Secret32, SigningKey},
    x509::{AnyPrivateKey, Certificate, Pkcs8ReadOptions, Time, Validity},
};

mod stream;
pub use stream::Stream;

/// The stream of the Tokio listener, as handed to an upgrade callback. Shut
/// it down to send close_notify before dropping it.
#[cfg(feature = "tokio")]
pub type AsyncStream = straumr_tls::TlsStream<tokio::net::TcpStream>;

const DAY: u64 = 86400;

fn invalid(error: impl Into<Box<dyn Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}

#[derive(Debug)]
struct IdentityInput {
    field: IdentityField,
    source: Box<dyn Error + Send + Sync>,
}

#[derive(Debug)]
enum IdentityField {
    Certificate(usize),
    PrivateKey,
    LeafAndKey,
}

impl std::fmt::Display for IdentityInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.field {
            IdentityField::Certificate(index) => write!(f, "certificate at index {index}"),
            IdentityField::PrivateKey => f.write_str("private key"),
            IdentityField::LeafAndKey => f.write_str("leaf certificate and private key"),
        }?;
        write!(f, ": {}", self.source)
    }
}

impl Error for IdentityInput {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

fn identity_input(
    field: IdentityField,
    error: impl Into<Box<dyn Error + Send + Sync>>,
) -> io::Error {
    invalid(IdentityInput {
        field,
        source: error.into(),
    })
}

/// A certificate chain, leaf first, with the private key of the leaf.
#[derive(Clone)]
pub struct Identity(tls::Identity);

impl Identity {
    /// Read every certificate in `chain` and one unencrypted private key in
    /// PKCS#8, SEC1 or PKCS#1 form. Fails if the key is not the leaf's.
    pub fn from_pem(chain: &str, key: &str) -> io::Result<Self> {
        const END: &str = "-----END CERTIFICATE-----";
        let mut certs = Vec::new();
        let mut rest = chain;
        while let Some(n) = rest.find(END) {
            let (block, tail) = rest.split_at(n + END.len());
            let cert = pem_decode(block, "CERTIFICATE")
                .map_err(|error| identity_input(IdentityField::Certificate(certs.len()), error))?;
            certs.push(cert);
            rest = tail;
        }
        if rest.contains("-----BEGIN CERTIFICATE-----") {
            return Err(identity_input(
                IdentityField::Certificate(certs.len()),
                "unterminated PEM block",
            ));
        }
        let key = if key.contains("-----BEGIN EC PRIVATE KEY-----") {
            AnyPrivateKey::Ecdsa(
                BoxedEcdsaPrivateKey::from_sec1_pem(key)
                    .map_err(|error| identity_input(IdentityField::PrivateKey, error))?,
            )
        } else if key.contains("-----BEGIN RSA PRIVATE KEY-----") {
            AnyPrivateKey::Rsa(
                BoxedRsaPrivateKey::from_pkcs1_pem(key)
                    .map_err(|error| identity_input(IdentityField::PrivateKey, error))?,
            )
        } else {
            AnyPrivateKey::from_pkcs8_pem(key, Pkcs8ReadOptions::new())
                .map_err(|error| identity_input(IdentityField::PrivateKey, error))?
        };
        Self::checked(certs, key)
    }

    /// DER certificates, leaf first, and an unencrypted PKCS#8 key.
    pub fn from_der(chain: Vec<Vec<u8>>, pkcs8: &[u8]) -> io::Result<Self> {
        let key = AnyPrivateKey::from_pkcs8_der(pkcs8, Pkcs8ReadOptions::new())
            .map_err(|error| identity_input(IdentityField::PrivateKey, error))?;
        Self::checked(chain, key)
    }

    fn checked(chain: Vec<Vec<u8>>, key: AnyPrivateKey) -> io::Result<Self> {
        let key = match key {
            AnyPrivateKey::Ecdsa(key) => SigningKey::Ecdsa(key),
            AnyPrivateKey::Rsa(key) => SigningKey::Rsa(key),
            AnyPrivateKey::Ed25519(key) => SigningKey::Ed25519(key),
            _ => return Err(invalid("the private key cannot sign")),
        };
        let identity = tls::Identity::new(chain, key);
        identity
            .check_key_matches_leaf()
            .map_err(|error| identity_input(IdentityField::LeafAndKey, error))?;
        Ok(Self(identity))
    }

    /// Generate a P-256 key and a certificate for these DNS names and IP
    /// addresses. 127.0.0.1 is always included. It is valid from yesterday
    /// and for a year, so a process that lives longer has to renew it with
    /// [`Acceptor::set_identity`].
    pub fn self_signed(names: &[&str]) -> io::Result<Self> {
        Self::self_signed_with_sources(names, &tls::SystemClock, &mut OsRng)
    }

    /// Generates a self-signed identity using caller-supplied time and entropy.
    pub fn self_signed_with_sources(
        names: &[&str],
        clock: &dyn tls::Clock,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> io::Result<Self> {
        let now = clock
            .unix_seconds()
            .ok_or_else(|| io::Error::other("certificate clock unavailable"))?;
        let expires = now
            .checked_add(365 * DAY)
            .ok_or_else(|| io::Error::other("certificate expiry is out of range"))?;
        let validity = Validity::new(
            Time::from_unix(now.saturating_sub(DAY)),
            Time::from_unix(expires),
        );
        let (cert, key) = Certificate::loopback_server_with_rng(&validity, names, rng)
            .inspect_err(|error| {
                if matches!(error, straumr_tls::x509::Error::Entropy(_)) {
                    straumr_diagnostics::report!(straumr_diagnostics::Event::EntropyUnavailable);
                }
            })
            .map_err(invalid)?;
        Self::checked(vec![cert.to_der().to_vec()], AnyPrivateKey::Ecdsa(key))
    }

    /// The chain as PEM, for a client to trust. Never contains the key.
    pub fn certificate_pem(&self) -> String {
        let blocks = self
            .0
            .cert_chain
            .as_ref()
            .into_iter()
            .flat_map(tls::CertChain::as_slice);
        blocks.map(|der| pem_encode("CERTIFICATE", der)).collect()
    }
}

/// What the handshake settled.
#[derive(Clone)]
#[non_exhaustive]
pub struct Info {
    /// The host name the client asked for. Compare it with the Host header
    /// before relying on it: a client may send two different names.
    pub server_name: Option<String>,
    /// `http/1.1`, or nothing if the client did not offer ALPN.
    pub alpn: Option<Vec<u8>>,
    pub version: Option<ProtocolVersion>,
    pub cipher_suite: Option<&'static str>,
    /// The client's DER chain, leaf first. Only a certificate that passed the
    /// configured `ClientAuth` gets this far. Empty for an anonymous client.
    pub client_certificates: Vec<Vec<u8>>,
}

impl std::fmt::Debug for Info {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Info")
            .field("server_name_present", &self.server_name.is_some())
            .field("alpn", &self.alpn)
            .field("version", &self.version)
            .field("cipher_suite", &self.cipher_suite)
            .field("client_certificate_count", &self.client_certificates.len())
            .finish()
    }
}

impl Info {
    fn new(conn: &Connection) -> Arc<Self> {
        Arc::new(Self {
            server_name: conn.peer_server_name().map(str::to_owned),
            alpn: conn.alpn_selected().map(<[u8]>::to_vec),
            version: conn.negotiated_version(),
            cipher_suite: conn.negotiated_cipher_suite_name(),
            client_certificates: conn
                .peer_certificates()
                .map_or_else(Vec::new, |chain| chain.as_slice().to_vec()),
        })
    }
}

/// Starts TLS on accepted connections. Clones share one configuration.
#[derive(Clone)]
pub struct Acceptor(Arc<RwLock<Arc<Config>>>);

impl Acceptor {
    /// TLS 1.2 and 1.3 with the default algorithms and no client certificates.
    pub fn new(identity: Identity) -> io::Result<Self> {
        Self::with_config(&Config::default(), identity)
    }

    /// Serve `identity` with other settings, such as `ClientAuth` or versions.
    pub fn with_config(config: &Config, identity: Identity) -> io::Result<Self> {
        let config = config.to_builder().identity(
            identity
                .0
                .cert_chain
                .map(tls::CertChain::into_vec)
                .unwrap_or_default(),
            identity.0.key,
        );
        Ok(Self(Arc::new(RwLock::new(prepare(config)?))))
    }

    /// Swap the certificate. Handshakes that start later use it. Connections
    /// and handshakes under way keep the old one. Whatever was stapled to the
    /// old certificate goes with it, and tickets issued under it stop working.
    /// On error nothing changes.
    pub fn set_identity(&self, identity: Identity) -> io::Result<()> {
        let mut slot = self.0.write().unwrap_or_else(PoisonError::into_inner);
        let mut config = slot.to_builder().replace_identity(identity.0);
        if slot.has_ticket_key() {
            let mut key = Secret32::zeroed();
            slot.entropy_source()
                .ok_or_else(|| io::Error::other("missing TLS entropy source"))?
                .try_fill(key.as_mut_bytes())
                .map_err(io::Error::other)?;
            config = config.ticket_key(key);
        }
        *slot = prepare(config)?;
        Ok(())
    }

    pub(crate) fn connection(&self) -> io::Result<Connection> {
        // Building the connection must not hold up a swap.
        let config = Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner));
        Connection::server(&config).map_err(io::Error::other)
    }

    /// Perform the handshake on a socket within `budget`. The stream makes it
    /// non-blocking, as `blocking::Socket` does. This is for accept loops of
    /// your own, together with `web::serve_connection`.
    /// `web::blocking::Server` does it for you. Call it on the connection's
    /// thread, not in the accept loop.
    pub fn accept(&self, socket: TcpStream, budget: Duration) -> io::Result<Stream> {
        self.accept_with_clock(socket, budget, Instant::now)
    }

    /// Performs a blocking handshake using the caller's monotonic clock.
    pub fn accept_with_clock(
        &self,
        socket: TcpStream,
        budget: Duration,
        clock: fn() -> Instant,
    ) -> io::Result<Stream> {
        let end = crate::time::Deadline::after(clock(), budget);
        let socket = crate::blocking::Socket::new(socket)?.release();
        Stream::accept(self.connection()?, Arc::new(socket), None, end, clock)
    }

    /// Perform the handshake on any Tokio stream. Put a timeout around it.
    #[cfg(feature = "tokio")]
    pub async fn accept_async<S>(&self, io: S) -> io::Result<(straumr_tls::TlsStream<S>, Arc<Info>)>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let stream = straumr_tls::TlsStream::new_async(io, self.connection()?).await?;
        let info = Info::new(stream.connection());
        Ok((stream, info))
    }
}

fn prepare(builder: ConfigBuilder) -> io::Result<Arc<Config>> {
    // Every builder here starts from a built `Config`, which has an
    // entropy source: `build` refuses one without.
    let config = builder.build().map_err(invalid)?;
    // Waiting for an external signer has no deadline and no async driver.
    if config.has_handshake_signer() {
        return Err(invalid("external signers are not supported"));
    }
    let builder = config
        .to_builder()
        .alpn(crate::exchange::listener_alpn(config.alpn_protocols())?);
    // The streams never read early data. Accepting it would lose requests.
    let config = builder.max_early_data(0).build().map_err(invalid)?;
    Connection::server(&config).map_err(invalid)?;
    Ok(Arc::new(config))
}

#[cfg(test)]
mod entropy_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use straumr_tls::{
        hash::Sha256,
        rng::{HmacDrbg, RngError},
    };

    /// Fails on demand, and counts the ticket-key-sized draws it served.
    struct TicketEntropy(AtomicBool, AtomicUsize);
    impl tls::EntropySource for TicketEntropy {
        fn fill(&self, _: &mut [u8]) {
            panic!("ticket rotation called the infallible entropy API");
        }

        fn try_fill(&self, dest: &mut [u8]) -> Result<(), RngError> {
            if self.0.load(Ordering::Relaxed) {
                return Err(RngError::Unavailable);
            }
            if dest.len() == 32 {
                self.1.fetch_add(1, Ordering::Relaxed);
            }
            dest.fill(0x9a);
            Ok(())
        }
    }

    #[test]
    fn identity_rotation_uses_configured_ticket_entropy_and_is_atomic() {
        let mut rng = HmacDrbg::<Sha256>::new(b"ticket rotation fixture", b"nonce", &[]);
        let identity =
            Identity::self_signed_with_sources(&["localhost"], &tls::SystemClock, &mut rng)
                .unwrap();
        let entropy = Arc::new(TicketEntropy(AtomicBool::new(false), AtomicUsize::new(0)));
        let source = Arc::clone(&entropy);
        let config = Config::builder()
            .rng(source)
            .ticket_key([0x33; 32])
            .build()
            .unwrap();
        let acceptor = Acceptor::with_config(&config, identity.clone()).unwrap();
        let before = entropy.1.load(Ordering::Relaxed);
        acceptor.set_identity(identity.clone()).unwrap();
        let saved = acceptor.0.read().unwrap().clone();
        // The new ticket key came from the configured source, once.
        assert_eq!(entropy.1.load(Ordering::Relaxed), before + 1);
        assert!(saved.has_ticket_key());
        entropy.0.store(true, Ordering::Relaxed);
        let error = acceptor.set_identity(identity).unwrap_err();
        assert!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<RngError>())
                .is_some()
        );
        assert!(Arc::ptr_eq(&saved, &acceptor.0.read().unwrap()));
    }
}
