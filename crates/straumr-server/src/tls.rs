//! HTTPS for both listeners, over straumr-tls.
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
//! std::fs::write("localhost.pem", identity.certificate_pem())?;
//! let server = Server::bind("127.0.0.1:8443", Config::default())?
//!     .with_tls(Acceptor::new(identity)?);
//! server.serve(|_| -> Decision<fn(Result<Vec<u8>, BodyError>) -> Response> {
//!     Decision::Respond(Response::text(200, "hello over TLS\n"))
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
    time::{Duration, Instant, SystemTime},
};
/// The TLS crate, for [`Config`](straumr_tls::tls::Config) and its types.
pub use straumr_tls;
use straumr_tls::{
    der::{pem_decode, pem_encode},
    ec::BoxedEcdsaPrivateKey,
    rng::{OsRng, RngCore},
    rsa::BoxedRsaPrivateKey,
    tls::{self, Config, Connection, ProtocolVersion, Secret32, SigningKey},
    x509::{AnyPrivateKey, Certificate, Pkcs8ReadOptions, Time, Validity},
};

mod stream;
pub use stream::Stream;

/// The stream of the Tokio listener, as handed to an upgrade callback. Shut
/// it down to send close_notify before dropping it.
#[cfg(feature = "tokio")]
pub type AsyncStream = straumr_tls::TlsStream<tokio::net::TcpStream>;

const HTTP: &[u8] = b"http/1.1";
const DAY: u64 = 86400;

fn invalid(error: impl Into<Box<dyn Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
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
            certs.push(pem_decode(block, "CERTIFICATE").map_err(invalid)?);
            rest = tail;
        }
        if rest.contains("-----BEGIN CERTIFICATE-----") {
            return Err(invalid("unterminated certificate"));
        }
        let key = if key.contains("-----BEGIN EC PRIVATE KEY-----") {
            AnyPrivateKey::Ecdsa(BoxedEcdsaPrivateKey::from_sec1_pem(key).map_err(invalid)?)
        } else if key.contains("-----BEGIN RSA PRIVATE KEY-----") {
            AnyPrivateKey::Rsa(BoxedRsaPrivateKey::from_pkcs1_pem(key).map_err(invalid)?)
        } else {
            AnyPrivateKey::from_pkcs8_pem(key, Pkcs8ReadOptions::new()).map_err(invalid)?
        };
        Self::checked(certs, key)
    }

    /// DER certificates, leaf first, and an unencrypted PKCS#8 key.
    pub fn from_der(chain: Vec<Vec<u8>>, pkcs8: &[u8]) -> io::Result<Self> {
        let key = AnyPrivateKey::from_pkcs8_der(pkcs8, Pkcs8ReadOptions::new()).map_err(invalid)?;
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
        identity.check_key_matches_leaf().map_err(invalid)?;
        Ok(Self(identity))
    }

    /// Generate a P-256 key and a certificate for these DNS names and IP
    /// addresses. 127.0.0.1 is always included. It is valid from yesterday
    /// and for a year, so a process that lives longer has to renew it with
    /// [`Acceptor::set_identity`].
    pub fn self_signed(names: &[&str]) -> io::Result<Self> {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let validity = Validity::new(
            Time::from_unix(now.saturating_sub(DAY)),
            Time::from_unix(now + 365 * DAY),
        );
        let (cert, key) = Certificate::loopback_server(&validity, names).map_err(invalid)?;
        Self::checked(vec![cert.to_der().to_vec()], AnyPrivateKey::Ecdsa(key))
    }

    /// The chain as PEM, for a client to trust. Never contains the key.
    pub fn certificate_pem(&self) -> String {
        let blocks = self.0.cert_chain.iter();
        blocks.map(|der| pem_encode("CERTIFICATE", der)).collect()
    }
}

/// What the handshake settled.
#[derive(Clone, Debug)]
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

impl Info {
    fn new(conn: &Connection) -> Arc<Self> {
        Arc::new(Self {
            server_name: conn.peer_server_name().map(str::to_owned),
            alpn: conn.alpn_selected().map(<[u8]>::to_vec),
            version: conn.negotiated_version(),
            cipher_suite: conn.negotiated_cipher_suite_name(),
            client_certificates: conn.peer_certificates().to_vec(),
        })
    }
}

/// Starts TLS on accepted connections. Clones share one configuration.
#[derive(Clone)]
pub struct Acceptor(Arc<RwLock<Arc<Config>>>);

impl Acceptor {
    /// TLS 1.2 and 1.3 with the default algorithms and no client certificates.
    pub fn new(identity: Identity) -> io::Result<Self> {
        Self::with_config(Config::default(), identity)
    }

    /// Serve `identity` with other settings, such as `ClientAuth` or versions.
    pub fn with_config(mut config: Config, identity: Identity) -> io::Result<Self> {
        config.identity = Some(identity.0);
        Ok(Self(Arc::new(RwLock::new(prepare(config)?))))
    }

    /// Swap the certificate. Handshakes that start later use it. Connections
    /// and handshakes under way keep the old one. Whatever was stapled to the
    /// old certificate goes with it, and tickets issued under it stop working.
    /// On error nothing changes.
    pub fn set_identity(&self, identity: Identity) -> io::Result<()> {
        let mut slot = self.0.write().unwrap_or_else(PoisonError::into_inner);
        let mut config = Config::clone(&slot);
        config.identity = Some(identity.0);
        config.stapled_ocsp_response = None;
        config.stapled_crl = None;
        config.raw_public_key_spki = None;
        if config.ticket_key.is_some() {
            let mut key = Secret32::zeroed();
            OsRng.fill_bytes(key.as_mut_bytes());
            config.ticket_key = Some(key);
        }
        *slot = prepare(config)?;
        Ok(())
    }

    pub(crate) fn connection(&self) -> io::Result<Connection> {
        // Building the connection must not hold up a swap.
        let config = Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner));
        Connection::server(&config).map_err(io::Error::other)
    }

    /// Perform the handshake on a blocking socket within `budget`. This is
    /// for accept loops of your own, for instance to run an application with
    /// WebSockets through `web::serve_connection`. Call it on the
    /// connection's thread, not in the accept loop.
    pub fn accept(&self, socket: TcpStream, budget: Duration) -> io::Result<Stream> {
        socket.set_nonblocking(false)?;
        let end = crate::blocking::Deadline::new(Instant::now(), budget);
        Stream::accept(self.connection()?, Arc::new(socket), None, end)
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

fn prepare(mut config: Config) -> io::Result<Arc<Config>> {
    // Waiting for an external signer has no deadline and no async driver.
    if config.signer.is_some() {
        return Err(invalid("external signers are not supported"));
    }
    if config.alpn_protocols.is_empty() {
        config.alpn_protocols.push(HTTP.to_vec());
    }
    if config.alpn_protocols.iter().any(|p| p != HTTP) {
        return Err(invalid("this server only speaks http/1.1"));
    }
    if config.rng.is_none() {
        config.rng = Some(Arc::new(OsRng));
    }
    // The streams never read early data. Accepting it would lose requests.
    config.max_early_data_size = 0;
    Connection::server(&config).map_err(invalid)?;
    Ok(Arc::new(config))
}
