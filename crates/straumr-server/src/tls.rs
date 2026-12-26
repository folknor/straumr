//! HTTPS for every listener, over straumr-tls.
//!
//! An [`Identity`] is a certificate chain and its key, loaded from PEM or DER
//! or generated on the spot. An [`Acceptor`] serves it, and every clone of it
//! sees a later [`Acceptor::set_identity`].
//!
//! ```no_run
//! use straumr_server::{BodyError, Response, blocking::{Config, Decision, Server}};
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
//! With [`Acceptor::new`] and [`Acceptor::private`] a web server answers ALPN with
//! `h2` if the client offers it, and else with `http/1.1`. With
//! [`Acceptor::with_config`] the ALPN list of the configuration decides, and `h2` has
//! to be in it. In any case `h2` is for TLS 1.3 alone, and for as long as
//! `web::Config::http2` is there. The callback server speaks `http/1.1` only. A
//! client that offers nothing the server can choose is refused, and one that does not
//! use ALPN is served HTTP/1.1. Connections close
//! with a close_notify alert. A peer that cuts the transport without one is
//! reported as [`std::io::ErrorKind::UnexpectedEof`], and a response this side
//! had to abandon is never followed by the alert, so the client can tell. One of TLS 1.2
//! that has said goodbye itself may get it all the same, as the answer to that.
use std::{error::Error, io, net::TcpStream, sync::Arc, time::Duration};
use straumr_base::Lock;
/// The cryptography, for the source of randomness that [`Identity::self_signed_with_sources`]
/// takes, and for keys.
pub use straumr_crypto;
use straumr_crypto::{
    der::{pem_decode, pem_encode},
    ec::BoxedEcdsaPrivateKey,
    keys::{AnyPrivateKey, Pkcs8ReadOptions},
    rng::{CryptoRng, OsRng, RngCore},
    rsa::BoxedRsaPrivateKey,
};
/// The TLS crate, for [`ServerConfig`] and its types.
pub use straumr_tls;
use straumr_tls::{
    tls::{self, Connection, HandshakeInfo, ServerConfig, ServerPolicy, SigningKey},
    x509::{Certificate, Time, Validity},
};

pub(crate) mod stream;
pub use stream::Stream;

/// The stream of the Tokio listener, as handed to an upgrade callback. Shut
/// it down to send close_notify before dropping it.
#[cfg(feature = "tokio")]
pub type AsyncStream = straumr_tls::TlsStream<tokio::net::TcpStream>;

const DAY: u64 = 86400;

fn invalid(error: impl Into<Box<dyn Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}

/// Why an [`Identity`] cannot be used. It is the direct payload of the
/// [`io::Error`] that says so, see [`of`](Self::of), and its source is the
/// reason.
pub struct IdentityError {
    field: IdentityField,
    source: Box<dyn Error + Send + Sync>,
}

/// The part of an [`Identity`] that is at fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityField {
    /// The certificate at this place in the chain. The leaf is at zero, also
    /// where there is none.
    Certificate(usize),
    PrivateKey,
    /// Each can be read, but the key is not that of the leaf.
    LeafAndKey,
}

impl IdentityError {
    pub fn field(&self) -> IdentityField {
        self.field
    }
    pub fn of(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }
}

impl std::fmt::Debug for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityError")
            .field("field", &self.field)
            .field("source", &crate::failure::shown(&*self.source))
            .finish()
    }
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.field {
            IdentityField::Certificate(index) => {
                write!(f, "the certificate at index {index} cannot be used")
            }
            IdentityField::PrivateKey => f.write_str("the private key cannot be used"),
            IdentityField::LeafAndKey => {
                f.write_str("the leaf certificate and the private key do not go together")
            }
        }
    }
}

impl Error for IdentityError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

/// What is wrong with an [`Identity`] that no parser has judged.
#[derive(Debug)]
pub(crate) struct Wrong(&'static str);
impl std::fmt::Display for Wrong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl Error for Wrong {}

fn identity_input(
    field: IdentityField,
    error: impl Into<Box<dyn Error + Send + Sync>>,
) -> io::Error {
    invalid(IdentityError {
        field,
        source: error.into(),
    })
}

/// A certificate chain, leaf first, with the private key of the leaf.
#[derive(Clone)]
pub struct Identity(tls::Identity);

/// For [`tls::ServerIdentity::new`] and what it can staple.
impl From<Identity> for tls::Identity {
    fn from(identity: Identity) -> Self {
        identity.0
    }
}

/// For [`ServerConfig::builder`] and [`Acceptor::with_config`], with nothing stapled.
impl From<Identity> for tls::ServerIdentity {
    fn from(identity: Identity) -> Self {
        identity.0.into()
    }
}

impl Identity {
    /// Read every certificate in `chain` and one unencrypted private key in
    /// PKCS#8, SEC1 or PKCS#1 form. Fails if the key is not the leaf's.
    /// Multiple private key blocks are ambiguous, even in different formats.
    /// The [`IdentityError`] in the error names the part at fault.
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
                Wrong("unterminated PEM block"),
            ));
        }
        // Each decoder checks only its own label. Select the format once,
        // without letting a second key in a different format go unnoticed.
        let mut labels = key
            .split("-----BEGIN ")
            .skip(1)
            .filter_map(|part| part.split_once("-----").map(|(label, _)| label))
            .filter(|label| *label == "PRIVATE KEY" || label.ends_with(" PRIVATE KEY"));
        let label = labels.next();
        if labels.next().is_some() {
            return Err(identity_input(
                IdentityField::PrivateKey,
                Wrong("more than one private key in the PEM input"),
            ));
        }
        let key = match label {
            Some("EC PRIVATE KEY") => AnyPrivateKey::Ecdsa(
                BoxedEcdsaPrivateKey::from_sec1_pem(key)
                    .map_err(|error| identity_input(IdentityField::PrivateKey, error))?,
            ),
            Some("RSA PRIVATE KEY") => AnyPrivateKey::Rsa(
                BoxedRsaPrivateKey::from_pkcs1_pem(key)
                    .map_err(|error| identity_input(IdentityField::PrivateKey, error))?,
            ),
            _ => AnyPrivateKey::from_pkcs8_pem(key, Pkcs8ReadOptions::new())
                .map_err(|error| identity_input(IdentityField::PrivateKey, error))?,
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
            AnyPrivateKey::MlDsa(key) => SigningKey::MlDsa(key),
            AnyPrivateKey::X25519(_) => {
                let error = Wrong("a key of this kind cannot sign");
                return Err(identity_input(IdentityField::PrivateKey, error));
            }
        };
        let empty = chain.iter().position(Vec::is_empty);
        let largest = (0..chain.len()).max_by_key(|&index| chain[index].len());
        let identity = tls::Identity::new(chain, key).map_err(|error| {
            let field = match error {
                tls::ConfigError::IdentityKeyMismatch => IdentityField::LeafAndKey,
                tls::ConfigError::IdentityChainEmpty => {
                    IdentityField::Certificate(empty.unwrap_or(0))
                }
                tls::ConfigError::IdentityChainTooLarge => {
                    IdentityField::Certificate(largest.unwrap_or(0))
                }
                tls::ConfigError::IdentityCertificate { index, .. }
                | tls::ConfigError::IdentityWeakSignature { index } => {
                    IdentityField::Certificate(index)
                }
                // The leaf may not sign.
                _ => IdentityField::Certificate(0),
            };
            identity_input(field, error)
        })?;
        Ok(Self(identity))
    }

    /// Generate a P-384 key and a certificate for these DNS names and IP
    /// addresses. 127.0.0.1 is always included. It is valid from yesterday
    /// and for a year, so a process that lives longer has to renew it with
    /// [`Acceptor::set_identity`].
    pub fn self_signed(names: &[&str]) -> io::Result<Self> {
        Self::self_signed_with_sources(names, &straumr_time::SystemClock, &mut OsRng)
    }

    /// Generates a self-signed identity using caller-supplied time and entropy.
    pub fn self_signed_with_sources(
        names: &[&str],
        clock: &dyn straumr_time::WallClock,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> io::Result<Self> {
        let now = clock
            .unix()
            .ok_or_else(|| io::Error::other("certificate clock unavailable"))?
            .as_secs();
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
        let blocks = self.0.chain().as_slice().iter();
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
    /// `h2` or `http/1.1`, or nothing if the client did not offer ALPN.
    pub alpn: Option<Vec<u8>>,
    /// The protocol version, the cipher suite, the group of the key exchange and
    /// whether this server asked for another key share, which costs a round trip.
    pub handshake: HandshakeInfo,
    /// The client's DER chain, leaf first. Only a certificate that passed the
    /// configured `ClientAuth` gets this far. Empty for an anonymous client.
    pub client_certificates: Vec<Vec<u8>>,
}

impl std::fmt::Debug for Info {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Info")
            .field("server_name_present", &self.server_name.is_some())
            .field("alpn", &self.alpn)
            .field("handshake", &self.handshake)
            .field("client_certificate_count", &self.client_certificates.len())
            .finish()
    }
}

impl Info {
    /// Fails only for a handshake that is not complete.
    fn new(conn: &Connection) -> io::Result<Arc<Self>> {
        let handshake = conn
            .handshake_info()
            .ok_or_else(|| io::Error::other("the TLS handshake is not complete"))?;
        Ok(Arc::new(Self {
            server_name: conn.peer_server_name().map(str::to_owned),
            alpn: conn.alpn_selected().map(<[u8]>::to_vec),
            handshake,
            client_certificates: conn
                .peer_certificates()
                .map_or_else(Vec::new, |chain| chain.as_slice().to_vec()),
        }))
    }
}

/// Starts TLS on accepted connections. Clones share one configuration.
#[derive(Clone)]
pub struct Acceptor(Arc<Shared>);

struct Shared {
    writers: Lock<()>,
    offers: Lock<Arc<Offers>>,
}

/// One configuration for drivers of either kind.
struct Offers {
    /// With HTTP/2, unless the application has left that out.
    all: ServerConfig,
    http1: ServerConfig,
}

impl Acceptor {
    /// For clients of others: [`ServerPolicy::public`], and no client certificates.
    ///
    /// Fails if the policy does not let `identity` sign: one with a P-521 key, or RSA below
    /// 2048 bits.
    pub fn new(identity: Identity) -> io::Result<Self> {
        Self::under(ServerPolicy::public(), identity)
    }

    /// For clients of our own alone: [`ServerPolicy::private`], so TLS 1.3 with
    /// X25519MLKEM768. `identity` needs a P-384 key, which [`Identity::self_signed`] has.
    /// The clients need
    /// [`ClientPolicy::private`](straumr_tls::tls::ClientPolicy::private) or something close to it.
    pub fn private(identity: Identity) -> io::Result<Self> {
        Self::under(ServerPolicy::private(), identity)
    }

    fn under(policy: ServerPolicy, identity: Identity) -> io::Result<Self> {
        let config = ServerConfig::builder(policy, identity.0).alpn(vec![
            crate::exchange::ALPN_H2.to_vec(),
            straumr_tls::ALPN_HTTP_11.to_vec(),
        ]);
        Self::with_config(&config.build().map_err(invalid)?)
    }

    /// Serve with a policy and settings of your own, such as `ClientAuth`. The identity is
    /// that of `config`. The ALPN protocols it names, best first, may be `h2` and
    /// `http/1.1`. An empty list offers only `http/1.1`. A nonempty list must
    /// include `http/1.1`, and any other name is an error. `h2` is chosen on TLS 1.3
    /// alone, and only by a driver that speaks HTTP/2 and has it turned on.
    ///
    /// The key can be in a device, behind a
    /// [`HandshakeSigner`](straumr_tls::tls::HandshakeSigner). While it signs, the handshake keeps to
    /// its time and hears a client that leaves and a stop, on every listener. A signer that
    /// [waits](straumr_tls::tls::SignOp) in one of its methods holds all of that up, and on Tokio
    /// whatever else the thread runs. Nobody here would sign by hand for a
    /// [`SigningKey::External`], so that is an error.
    pub fn with_config(config: &ServerConfig) -> io::Result<Self> {
        Ok(Self(Arc::new(Shared {
            writers: Lock::new(()),
            offers: Lock::new(prepare(config)?),
        })))
    }

    /// Swap the certificate. Handshakes that start later use it. Connections
    /// and handshakes under way keep the old one. Whatever was stapled to the
    /// old certificate goes with it. The policy stays, and one that does not let the new
    /// identity sign is an error. On error nothing changes.
    pub fn set_identity(&self, identity: Identity) -> io::Result<()> {
        // Serialize rotations while handshakes keep using the current offers.
        let _writer = self.0.writers.lock();
        let current = self.offers();
        let config = current.all.to_builder().identity(identity.0).build();
        let next = prepare(&config.map_err(invalid)?)?;
        *self.0.offers.lock() = next;
        Ok(())
    }

    fn offers(&self) -> Arc<Offers> {
        Arc::clone(&self.0.offers.lock())
    }

    /// For a driver that speaks HTTP/2 or does not.
    pub(crate) fn connection(&self, http2: bool) -> Connection {
        // Building the connection must not hold up a swap.
        let offers = self.offers();
        Connection::server(if http2 { &offers.all } else { &offers.http1 })
    }

    /// Perform the handshake on a socket within `budget`. The stream makes it
    /// non-blocking, as `blocking::Socket` does. This is for accept loops of
    /// your own, together with `web::serve_connection`.
    /// `web::blocking::Server` does it for you, and speaks HTTP/2 as well, which
    /// is not offered here. Call it on the connection's
    /// thread, not in the accept loop.
    pub fn accept(&self, socket: TcpStream, budget: Duration) -> io::Result<Stream> {
        self.accept_with_clock(socket, budget, Arc::new(straumr_time::SystemClock))
    }

    /// Performs a blocking handshake using the caller's monotonic clock. The stream keeps to
    /// it as well, until a driver such as `web::serve_connection` serves it: from then on it
    /// goes by that of the driver, also if the driver gives it back. On one that does not
    /// [keep the system's time](straumr_time::Clock::keeps_system_time), whatever waits for the
    /// socket looks at it every tenth of a second.
    pub fn accept_with_clock(
        &self,
        socket: TcpStream,
        budget: Duration,
        clock: Arc<dyn straumr_time::Clock>,
    ) -> io::Result<Stream> {
        let end = crate::time::Deadline::after(clock.now(), budget);
        let socket = crate::blocking::Socket::new(socket)?.release();
        Stream::accept(self.connection(false), Arc::new(socket), None, end, clock)
    }

    /// Perform the handshake on any Tokio stream. Put a timeout around it. Only
    /// `http/1.1` is offered, as with [`accept`](Self::accept), so this is also for the
    /// hook of `web::runtime::Server::tcp_with`, which passes on the stream alone.
    ///
    /// If you serve the stream with `web::runtime::serve_connection` and an
    /// `OnDisconnect` that looks for clients that leave, call
    /// [`end_before_answer`](straumr_tls::TlsStream::end_before_answer) on it first.
    #[cfg(feature = "tokio")]
    pub async fn accept_async<S>(&self, io: S) -> io::Result<(straumr_tls::TlsStream<S>, Arc<Info>)>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.accept_any(io, false).await
    }

    /// As [`accept_async`](Self::accept_async), and offer HTTP/2 too, unless the
    /// acceptor was [made](Self::with_config) without. This is for
    /// `web::runtime::serve_connection`, which speaks what the client has chosen if
    /// it is told: put the [`Info`] into `ContextInfo::tls`, and leave `Config::http2`
    /// on. If that is off, a connection whose client has chosen HTTP/2 ends with an
    /// error. Without the [`Info`] the server takes the stream for cleartext, where
    /// HTTP/2 needs `Http2::prior_knowledge`.
    #[cfg(feature = "tokio")]
    pub async fn accept_http2<S>(&self, io: S) -> io::Result<(straumr_tls::TlsStream<S>, Arc<Info>)>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.accept_any(io, true).await
    }

    #[cfg(feature = "tokio")]
    pub(crate) async fn accept_any<S>(
        &self,
        io: S,
        http2: bool,
    ) -> io::Result<(straumr_tls::TlsStream<S>, Arc<Info>)>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let stream = straumr_tls::TlsStream::new_async(io, self.connection(http2)).await?;
        let info = Info::new(stream.connection())?;
        Ok((stream, info))
    }
}

fn prepare(config: &ServerConfig) -> io::Result<Arc<Offers>> {
    config.check_automatic_signing().map_err(invalid)?;
    let alpn = crate::exchange::listener_alpn(config.alpn_protocols())?;
    let offer = |alpn| config.to_builder().alpn(alpn).build().map_err(invalid);
    Ok(Arc::new(Offers {
        all: offer(alpn)?,
        http1: offer(vec![straumr_tls::ALPN_HTTP_11.to_vec()])?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_file_never_selects_between_private_keys() {
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2044, 1, 1, 0, 0, 0),
        );
        let (leaf, key) = Certificate::loopback_server(&validity, &["localhost"]).unwrap();
        let cert = leaf.to_pem();
        let sec1 = key.to_sec1_pem();
        let pkcs8 = key.to_pkcs8_pem();
        for key in [&sec1, &pkcs8] {
            Identity::from_pem(&cert, key).unwrap();
        }
        for keys in [format!("{sec1}{pkcs8}"), format!("{pkcs8}{sec1}")] {
            let error = Identity::from_pem(&cert, &keys).err().unwrap();
            assert_eq!(
                IdentityError::of(&error).unwrap().field(),
                IdentityField::PrivateKey
            );
        }
    }

    fn config_error(error: &io::Error) -> Option<&tls::ConfigError> {
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        error.get_ref()?.downcast_ref()
    }

    /// One with a P-256 key, which the public profile takes and the private one does not.
    fn p256() -> Identity {
        use straumr_crypto::ec::CurveId;
        use straumr_tls::x509::{CertSigner, DistinguishedName};
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2044, 1, 1, 0, 0, 0),
        );
        let name = DistinguishedName::common_name("localhost");
        let signer = CertSigner::Ecdsa(&key);
        let cert =
            Certificate::self_signed_general(&signer, &name, &validity, 1, false, &["localhost"])
                .unwrap();
        Identity::checked(vec![cert.to_der().to_vec()], AnyPrivateKey::Ecdsa(key)).unwrap()
    }

    #[test]
    fn mldsa_identities_load_and_rotate_under_the_chosen_policy() {
        use straumr_crypto::mldsa::ParameterSet;
        use tls::{PrivateAuthentication, PrivateExchange};
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2044, 1, 1, 0, 0, 0),
        );
        let (leaf, key) =
            Certificate::loopback_mldsa(ParameterSet::MlDsa44, &validity, &[]).unwrap();
        let identity =
            Identity::from_der(vec![leaf.to_der().to_vec()], &key.to_pkcs8_der()).unwrap();
        assert!(Acceptor::new(identity.clone()).is_err());
        let policy = ServerPolicy::private_with(
            PrivateExchange::X25519MlKem768,
            PrivateAuthentication::MlDsa,
        );
        let config = ServerConfig::builder(policy, identity).build().unwrap();
        let acceptor = Acceptor::with_config(&config).unwrap();
        let (leaf, key) =
            Certificate::loopback_mldsa(ParameterSet::MlDsa87, &validity, &[]).unwrap();
        let pem = straumr_crypto::der::pem_encode("PRIVATE KEY", &key.to_pkcs8_der());
        acceptor
            .set_identity(Identity::from_pem(&leaf.to_pem(), &pem).unwrap())
            .unwrap();
        assert!(
            acceptor
                .set_identity(Identity::self_signed(&["localhost"]).unwrap())
                .is_err()
        );
    }

    #[test]
    fn a_refused_identity_leaves_the_old_one() {
        let generated = || Identity::self_signed(&["localhost"]).unwrap();
        let acceptor = Acceptor::private(generated()).unwrap();
        let before = acceptor.offers();
        let refused = Some(&tls::ConfigError::IdentityNotPermitted);
        let error = acceptor.set_identity(p256()).unwrap_err();
        assert_eq!(config_error(&error), refused);
        assert!(Arc::ptr_eq(&before, &acceptor.offers()));
        acceptor.set_identity(generated()).unwrap();
        // The policy is still the private one.
        let error = acceptor.set_identity(p256()).unwrap_err();
        assert_eq!(config_error(&error), refused);
        assert_eq!(
            config_error(&Acceptor::private(p256()).err().unwrap()),
            refused
        );
        Acceptor::new(p256()).unwrap();
    }

    /// Nobody is there to sign by hand. A device signs by itself.
    #[test]
    fn a_manual_key_is_refused() {
        let identity = tls::Identity::from(Identity::self_signed(&["localhost"]).unwrap());
        let chain = identity.chain().as_slice().to_vec();
        struct Device;
        impl tls::HandshakeSigner for Device {
            fn schemes(&self) -> Vec<straumr_tls::signature_registry::SignatureScheme> {
                vec![straumr_tls::signature_registry::SignatureScheme::ECDSA_SECP384R1_SHA384]
            }
            fn start_sign(
                &self,
                _: straumr_tls::signature_registry::SignatureScheme,
                _: &[u8],
                _: &dyn straumr_crypto::rng::EntropySource,
            ) -> Result<Box<dyn tls::SignOp>, tls::Error> {
                Err(tls::Error::InappropriateState)
            }
        }
        let schemes = tls::HandshakeSigner::schemes(&Device);
        let accept = |identity: tls::Identity| {
            let config = ServerConfig::builder(ServerPolicy::private(), identity);
            Acceptor::with_config(&config.build().unwrap())
        };
        let manual = tls::Identity::new(chain.clone(), SigningKey::External { schemes });
        let error = accept(manual.unwrap()).err().unwrap();
        assert_eq!(config_error(&error), Some(&tls::ConfigError::ManualSigner));
        accept(tls::Identity::with_signer(chain, Arc::new(Device)).unwrap()).unwrap();
    }
}
