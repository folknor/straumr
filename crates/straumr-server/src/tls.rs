//! HTTPS for every listener, over straumr-tls.
//!
//! An [`Identity`] is a certificate chain and its key, loaded from PEM or DER
//! or generated on the spot. An [`Acceptor`] serves it, and every clone of it
//! sees a later [`Acceptor::set_identity`] or [`Acceptor::replace`].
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
//! Without the `h2` feature only `http/1.1` is accepted in ALPN.
//! With `h2` and the configuration of [`Acceptor::new`] and [`Acceptor::private`] a web server answers ALPN with
//! `h2` if the client offers it, and else with `http/1.1`. With
//! [`Acceptor::with_config`] and [`Acceptor::replace`] the ALPN list of the configuration decides, and `h2` has
//! to be in it. In any case `h2` is for TLS 1.3 alone, and for as long as
//! `web::Config::http2` is there. The callback server speaks `http/1.1` only. A
//! client that offers nothing the server can choose is refused, and one that does not
//! use ALPN is served HTTP/1.1. Connections close
//! with a close_notify alert. A peer that cuts the transport without one is
//! reported as [`std::io::ErrorKind::UnexpectedEof`], and a response this side
//! had to abandon is never followed by the alert, so the client can tell. One of TLS 1.2
//! that has said goodbye itself may get it all the same, as the answer to that.
use crate::{HttpProtocol, locks::OffersLock};
use aging::Aging;
use std::{error::Error, io, net::TcpStream, sync::Arc};
use straumr_base::entropy::OsRng;
/// The cryptography, for the source of randomness that [`Identity::self_signed_with_sources`]
/// takes, and for keys.
pub use straumr_crypto;
use straumr_crypto::{
    der::{PemBlock, PemLabel, pem_blocks, pem_encode},
    keys::{AnyPrivateKey, PrivateKeyReadOptions},
    rng::CryptoRng,
};
/// The certificates, such as the chain of a client in [`Info`] and the roots for `ClientAuth`.
pub use straumr_pki;
use straumr_pki::x509::{Certificate, Time, Validity};
/// The TLS crate, for [`ServerConfig`] and its types.
pub use straumr_tls;
use straumr_tls::{
    tls,
    tls::{Connection, HandshakeInfo, ServerConfig, ServerPolicy, SigningKey},
};

mod aging;
pub(crate) mod stream;
pub use stream::Stream;

/// The stream of the Tokio listener, as handed to an upgrade callback. Shut
/// it down to send close_notify before dropping it.
#[cfg(feature = "tokio")]
pub type AsyncStream = straumr_tls::TlsStream<tokio::net::TcpStream>;

use crate::tuning::certificate::{BACKDATE, LIFETIME};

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
    MissingChain,
    LeafUsage,
    /// The certificate at this place in the chain. The leaf is at zero.
    Certificate(straumr_pki::IdentityIndex),
    /// The chain as a whole exceeds the message limit.
    CertificateChain,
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
            .field("source", &straumr_base::Shown::new(&*self.source))
            .finish()
    }
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.field {
            IdentityField::MissingChain => f.write_str("the identity has no certificate"),
            IdentityField::LeafUsage => f.write_str("the leaf does not permit signing"),
            IdentityField::Certificate(index) => {
                write!(f, "the certificate at index {index} cannot be used")
            }
            IdentityField::CertificateChain => {
                f.write_str("the certificate chain exceeds a TLS limit")
            }
            IdentityField::PrivateKey => f.write_str("the private key cannot be used"),
            IdentityField::LeafAndKey => {
                f.write_str("the leaf certificate and the private key do not go together")
            }
        }
    }
}

impl Error for IdentityError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}
impl straumr_base::QuotesNobody for IdentityError {}

/// The validity interval for a generated identity cannot be computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationError {
    ClockUnavailable,
    ExpiryOverflow,
}
impl std::fmt::Display for GenerationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ClockUnavailable => "certificate clock unavailable",
            Self::ExpiryOverflow => "certificate expiry is out of range",
        })
    }
}
impl Error for GenerationError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for GenerationError {}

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

/// For [`ServerConfig::builder`] and [`Acceptor::set_identity`], with nothing stapled.
impl From<Identity> for tls::ServerIdentity {
    fn from(identity: Identity) -> Self {
        identity.0.into()
    }
}

impl Identity {
    /// Read every certificate in `chain` and one unencrypted private key in
    /// PKCS#8, SEC1 or PKCS#1 form. Fails if the key is not the leaf's.
    /// Multiple private key blocks are ambiguous, even in different formats.
    /// Other blocks are passed over, so both can come from one text. A certificate that is damaged or of another
    /// kind, such as OpenSSL's `TRUSTED CERTIFICATE`, is an error: the chain would lack it.
    /// The [`IdentityError`] in the error names the part at fault.
    pub fn from_pem(chain: &str, key: &str) -> io::Result<Self> {
        let certs = pem_blocks(chain)
            .filter(PemBlock::is_certificate)
            .enumerate()
            .map(|(index, block)| {
                block.decode_as(PemLabel::Certificate).map_err(|error| {
                    identity_input(
                        IdentityField::Certificate(straumr_pki::IdentityIndex(index)),
                        error,
                    )
                })
            })
            .collect::<io::Result<_>>()?;
        let key = PrivateKeyReadOptions::new()
            .read_pem(key)
            .map(|loaded| loaded.key)
            .map_err(|error| identity_input(IdentityField::PrivateKey, error))?;
        Self::checked(certs, key)
    }

    /// DER certificates, leaf first, and an unencrypted PKCS#8 key.
    pub fn from_der(chain: Vec<Vec<u8>>, pkcs8: &[u8]) -> io::Result<Self> {
        let key = PrivateKeyReadOptions::new()
            .read_der(pkcs8)
            .map(|loaded| loaded.key)
            .map_err(|error| identity_input(IdentityField::PrivateKey, error))?;
        Self::checked(chain, key)
    }

    fn checked(chain: Vec<Vec<u8>>, key: AnyPrivateKey) -> io::Result<Self> {
        let key = SigningKey::try_from(key)
            .map_err(|error| identity_input(IdentityField::PrivateKey, error))?;
        let identity = tls::Identity::new(chain, key).map_err(|error| {
            use tls::IdentityError as E;
            let field = match &error {
                E::ChainEmpty => IdentityField::MissingChain,
                E::KeyUsage => IdentityField::LeafUsage,
                E::KeyMismatch => IdentityField::LeafAndKey,
                E::Certificate { index, .. } | E::WeakSignature { index } => {
                    IdentityField::Certificate(*index)
                }
                E::Entries { .. } | E::Links { .. } | E::ChainTooLarge { .. } => {
                    IdentityField::CertificateChain
                }
                E::SignerKey(_) => IdentityField::PrivateKey,
            };
            identity_input(field, error)
        })?;
        Ok(Self(identity))
    }

    /// Generate a P-384 key and a certificate for these DNS names and IP
    /// addresses. 127.0.0.1 is always included. It is valid from yesterday
    /// and for a year, so a process that lives longer has to renew it with
    /// [`Acceptor::set_identity`]. An acceptor whose certificate is not renewed in time
    /// reports `ServerIdentityAges` to the diagnostics, and goes on serving it.
    pub fn self_signed(names: &[&str]) -> io::Result<Self> {
        Self::self_signed_with_sources(names, &straumr_host::SystemClock, &mut OsRng)
    }

    /// Generates a self-signed identity using caller-supplied time and entropy.
    pub fn self_signed_with_sources(
        names: &[&str],
        clock: &dyn straumr_base::time::WallClock,
        rng: &mut impl CryptoRng,
    ) -> io::Result<Self> {
        let now = straumr_base::time::unix(clock)
            .ok_or_else(|| io::Error::other(GenerationError::ClockUnavailable))?
            .as_secs();
        let expires = now
            .checked_add(LIFETIME)
            .ok_or_else(|| io::Error::other(GenerationError::ExpiryOverflow))?;
        let validity = Validity::new(
            Time::from_unix(now.saturating_sub(BACKDATE)),
            Time::from_unix(expires),
        )
        .map_err(io::Error::other)?;
        let names = straumr_pki::ReferenceName::parse_hosts(names).map_err(invalid)?;
        let (cert, key) = Certificate::loopback_server_with_rng(&validity, &names, rng)
            .inspect_err(|error| {
                if matches!(
                    error,
                    straumr_pki::issue::IssueError::Invalid(straumr_pki::x509::Error::Entropy(_))
                ) {
                    // diagnostics only: no server has this identity yet.
                    straumr_diagnostics::report!(
                        straumr_diagnostics::EntropyEvent::EntropyUnavailable
                    );
                }
            })
            .map_err(invalid)?;
        Self::checked(vec![cert.to_der().to_vec()], AnyPrivateKey::Ecdsa(key))
    }

    /// The chain as PEM, for a client to trust. Never contains the key.
    pub fn certificate_pem(&self) -> String {
        let blocks = self.0.chain().as_slice().iter();
        blocks
            .map(|der| pem_encode(PemLabel::Certificate, der))
            .collect()
    }
}

/// The best protocol that a server of this build speaks.
const SPOKEN: HttpProtocol = if cfg!(feature = "h2") {
    HttpProtocol::Http2
} else {
    HttpProtocol::Http1
};

fn names(protocols: &[HttpProtocol]) -> Vec<Vec<u8>> {
    protocols.iter().map(|p| p.alpn().to_vec()).collect()
}

/// The list of a driver that speaks HTTP/1.1 alone, of a `configured` one. That can name only
/// what this build speaks.
fn restricted(configured: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, crate::InvalidSetting> {
    let mut http1 = configured.is_empty();
    for name in configured {
        let named = HttpProtocol::from_alpn(name)
            .filter(|protocol| SPOKEN.offer().contains(protocol))
            .ok_or(crate::InvalidSetting::UnknownProtocol)?;
        http1 |= named == HttpProtocol::Http1;
    }
    if !http1 {
        return Err(crate::InvalidSetting::Http11Missing);
    }
    Ok(names(HttpProtocol::Http1.offer()))
}

#[cfg(not(feature = "h2"))]
#[test]
fn only_http11_can_be_negotiated_without_h2() {
    assert_eq!(SPOKEN.offer(), [HttpProtocol::Http1]);
    let both = names(HttpProtocol::Http2.offer());
    assert_eq!(
        restricted(&both),
        Err(crate::InvalidSetting::UnknownProtocol)
    );
}

/// Our own side of the handshake has chosen a protocol that it did not offer. No peer can bring that
/// about, nor a setting.
#[derive(Debug)]
pub(crate) struct SelectionFault;
impl std::fmt::Display for SelectionFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TLS chose a protocol that this server did not offer")
    }
}
impl Error for SelectionFault
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for SelectionFault {}
impl SelectionFault {
    pub(crate) fn is(error: &io::Error) -> bool {
        error
            .get_ref()
            .is_some_and(<dyn Error + Send + Sync>::is::<Self>)
    }
}

#[derive(Clone)]
#[non_exhaustive]
pub struct Info {
    /// The host name the client asked for. Compare it with the Host header
    /// before relying on it: a client may send two different names.
    pub server_name: Option<tls::OfferedName>,
    /// What ALPN has settled, or nothing if the client did not use it, which means HTTP/1.1.
    pub alpn: Option<HttpProtocol>,
    /// The protocol version, the cipher suite, the group of the key exchange and
    /// whether this server asked for another key share, which costs a round trip.
    pub handshake: HandshakeInfo,
    /// The client's DER chain, leaf first. Only a certificate that passed the
    /// configured `ClientAuth` gets this far. `None` for an anonymous client. The connection
    /// has the same chain, and not another copy of it.
    pub client_certificates: Option<straumr_pki::CertChain>,
}

impl std::fmt::Debug for Info {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let certificates = self.client_certificates.as_ref();
        let count = certificates.map_or(0, |chain| chain.as_slice().len());
        f.debug_struct("Info")
            .field("server_name_present", &self.server_name.is_some())
            .field("alpn", &self.alpn)
            .field("handshake", &self.handshake)
            .field("client_certificate_count", &count)
            .finish()
    }
}

impl Info {
    /// Require a completed handshake, and that it has selected what was offered with `best`.
    fn new(conn: &Connection, best: HttpProtocol) -> io::Result<Arc<Self>> {
        let handshake = conn
            .handshake_info()
            .ok_or_else(|| io::Error::other("the TLS handshake is not complete"))?;
        let alpn = conn.alpn_selected().map(|name| {
            HttpProtocol::negotiated(best.offer(), Some(name))
                .ok_or_else(|| io::Error::other(SelectionFault))
        });
        Ok(Arc::new(Self {
            server_name: conn.peer_server_name().cloned(),
            alpn: alpn.transpose()?,
            handshake,
            client_certificates: conn.peer_certificates().cloned(),
        }))
    }
}

/// Starts TLS on accepted connections. Clones share one configuration.
#[derive(Clone)]
pub struct Acceptor(Arc<OffersLock<Arc<Offers>>>);

/// What an [`Acceptor`] was serving at one moment, from [`Acceptor::snapshot`]. It keeps that
/// configuration alive, with its keys.
#[derive(Clone)]
pub struct Snapshot(Arc<Offers>);

impl Snapshot {
    /// Correlates `ServerIdentityAges` with this acceptor until its leaf changes.
    pub fn identity_generation(&self) -> straumr_base::ids::IdentityGeneration {
        self.0.aging.generation
    }

    /// The configuration, to start a new one from with [`ServerConfig::to_builder`]. If it was
    /// made with an empty ALPN list, that is `http/1.1` here, which is what an acceptor takes
    /// it for.
    pub fn config(&self) -> &ServerConfig {
        &self.0.all
    }
}

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Snapshot").field(self.config()).finish()
    }
}

/// Why [`Acceptor::replace`] changed nothing.
#[non_exhaustive]
pub enum ReplaceError {
    /// The snapshot is not of what the acceptor serves now. It has been given a configuration
    /// since, be it an equal one, or the snapshot is of another acceptor.
    Changed,
    /// The new configuration cannot be served, for the reason that
    /// [`Acceptor::with_config`] would give.
    Invalid(io::Error),
}

impl std::fmt::Debug for ReplaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Changed => f.write_str("Changed"),
            Self::Invalid(error) => f
                .debug_tuple("Invalid")
                .field(&straumr_base::Shown::new(error))
                .finish(),
        }
    }
}

impl std::fmt::Display for ReplaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Changed => "the snapshot is not of what the acceptor serves now",
            Self::Invalid(_) => "the acceptor cannot serve the new configuration",
        })
    }
}

impl Error for ReplaceError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Changed => None,
            Self::Invalid(error) => Some(error),
        }
    }
}
impl straumr_base::QuotesNobody for ReplaceError {}

/// A handshake that has yet to come, and the best protocol that it can settle on.
pub(crate) struct Offered {
    pub conn: Connection,
    /// Of those in its configuration.
    pub best: HttpProtocol,
}

/// One configuration for drivers of either kind. The two share all but their ALPN list.
struct Offers {
    /// With HTTP/2, unless the application has left that out.
    all: ServerConfig,
    http1: ServerConfig,
    /// Shared with the offers before, if those had the same leaf.
    aging: Arc<Aging>,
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
    /// SecP384r1MLKEM1024. `identity` needs a P-384 key, which [`Identity::self_signed`] has.
    /// The clients need that group and have to accept such a key.
    /// [`ClientPolicy::private`](straumr_tls::tls::ClientPolicy::private) does. Public clients
    /// send the share after a retry. For clients that have X25519MLKEM768 and not this
    /// group, build a [`ServerConfig`] with [`ServerPolicy::private_with`] for
    /// [`with_config`](Self::with_config).
    pub fn private(identity: Identity) -> io::Result<Self> {
        Self::under(ServerPolicy::private(), identity)
    }

    fn under(policy: ServerPolicy, identity: Identity) -> io::Result<Self> {
        let config = ServerConfig::builder(policy, identity.0).alpn(names(SPOKEN.offer()));
        Self::with_config(&config.build().map_err(invalid)?)
    }

    /// Serve with a policy and settings of your own, such as `ClientAuth`. The identity is
    /// that of `config`. The ALPN protocols it names, best first, may be `h2` (with the feature) and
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
        let offers = prepare(config, None)?;
        offers.look();
        Ok(Self(Arc::new(OffersLock::new(offers))))
    }

    /// Replace the certificate, what signs for it and all that is stapled to it. Handshakes
    /// that start later use the new ones. Connections and handshakes under way keep the old.
    /// The policy and every other setting stay, also one that is
    /// [replaced](Self::replace) at the same time. A policy that does not let the new
    /// identity sign is an error, and on error this changes nothing.
    ///
    /// An [`Identity`] will do. A [`tls::Identity`] can have its key in a device, as in
    /// [`with_config`](Self::with_config), and turns TLS 1.2 off if it has a
    /// [`HandshakeSigner`](straumr_tls::tls::HandshakeSigner). A [`tls::ServerIdentity`] comes
    /// with staples.
    ///
    /// It does not matter which identity is there before. So do not renew a staple with a changed
    /// copy of an earlier identity: that would bring back an old certificate, or an old staple
    /// beside the new one, if somebody has replaced it since. [`replace`](Self::replace) notices.
    pub fn set_identity(&self, identity: impl Into<tls::ServerIdentity>) -> io::Result<()> {
        let identity = identity.into();
        self.change(|config| config.to_builder().identity(identity.clone()).build())
    }

    /// What is served now, to change it with [`replace`](Self::replace).
    pub fn snapshot(&self) -> Snapshot {
        Snapshot(self.offers())
    }

    /// Serve `config` from now on, if nothing has changed since the snapshot. This is for what
    /// ages beside the certificate, such as a staple, or the CRLs and the roots that client
    /// certificates are checked against, and for a new policy. `config` has to be as
    /// [`with_config`](Self::with_config) wants it. As with
    /// [`set_identity`](Self::set_identity), connections and handshakes under way keep what
    /// they have: nobody is asked again, also if the new CRLs revoke a client's certificate. A
    /// socket that was accepted and whose handshake has yet to start gets the new configuration.
    ///
    /// Take the snapshot before the work that depends on it. Nobody but the client checks that a
    /// staple is for the certificate, so one that was asked for before a rotation must not be
    /// installed after it:
    ///
    /// ```no_run
    /// use straumr_server::tls::{Acceptor, straumr_pki::CertChain};
    /// fn renew(
    ///     acceptor: &Acceptor,
    ///     ask_the_ca: impl Fn(&CertChain) -> std::io::Result<Vec<u8>>,
    /// ) -> Result<(), Box<dyn std::error::Error>> {
    ///     let now = acceptor.snapshot();
    ///     let own = now.config().identity().clone();
    ///     let response = ask_the_ca(own.identity().chain())?;
    ///     let own = own.stapled_ocsp_response(response)?;
    ///     acceptor.replace(&now, &now.config().to_builder().identity(own).build()?)?;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// After [`ReplaceError::Changed`] start again from a new snapshot, and see whether what you
    /// have still fits. The same `config` with a newer snapshot would undo what has changed. One
    /// that cannot be served is [`ReplaceError::Invalid`], also if the snapshot is old.
    pub fn replace(&self, since: &Snapshot, config: &ServerConfig) -> Result<(), ReplaceError> {
        let next = prepare(config, Some(&since.0)).map_err(ReplaceError::Invalid)?;
        if self.publish(&since.0, &next) {
            Ok(())
        } else {
            Err(ReplaceError::Changed)
        }
    }

    /// Goes on from whatever is there, and again if that is replaced meanwhile.
    fn change(
        &self,
        change: impl Fn(&ServerConfig) -> Result<ServerConfig, tls::ConfigError>,
    ) -> io::Result<()> {
        loop {
            let since = self.offers();
            let next = prepare(&change(&since.all).map_err(invalid)?, Some(&since))?;
            if self.publish(&since, &next) {
                return Ok(());
            }
        }
    }

    /// Whether `since` was still there. `next` has to be new: one that was served before
    /// would make an old snapshot count again.
    ///
    /// Signers and verifiers are the application's, and nothing of that is dropped under the
    /// lock: `since` keeps what is replaced, and the caller has `next`. Their clock is
    /// asked for the time after it, and only of what was installed.
    fn publish(&self, since: &Arc<Offers>, next: &Arc<Offers>) -> bool {
        let unchanged = {
            let mut offers = self.0.lock();
            let unchanged = Arc::ptr_eq(&offers, since);
            if unchanged {
                *offers = Arc::clone(next);
            }
            unchanged
        };
        if unchanged {
            next.look();
        }
        unchanged
    }

    fn offers(&self) -> Arc<Offers> {
        Arc::clone(&self.0.lock())
    }

    /// For a driver that speaks this protocol and those below it.
    pub(crate) fn connection(&self, best: HttpProtocol) -> Offered {
        // Building the connection must not hold up a change.
        let offers = self.offers();
        offers.look();
        let config = match best {
            HttpProtocol::Http2 => &offers.all,
            _ => &offers.http1,
        };
        // The application can have left out what the driver would speak.
        let http2 = HttpProtocol::Http2;
        let offers_http2 = config.alpn_protocols().iter().any(|p| p == http2.alpn());
        Offered {
            conn: Connection::server(config),
            best: if offers_http2 {
                http2
            } else {
                HttpProtocol::Http1
            },
        }
    }

    /// Perform the handshake on a socket within `budget`. The stream makes it
    /// non-blocking, as `blocking::Socket` does. This is for accept loops of
    /// your own, together with `web::serve_connection`.
    /// `web::blocking::Server` does it for you, and speaks HTTP/2 as well, which
    /// is not offered here. Call it on the connection's
    /// thread, not in the accept loop.
    pub fn accept(
        &self,
        socket: TcpStream,
        budget: impl Into<straumr_base::time::Timeout>,
    ) -> io::Result<Stream> {
        self.accept_with_clock(socket, budget, Arc::new(straumr_host::SystemClock))
    }

    /// Performs a blocking handshake using the caller's monotonic clock. The stream keeps to
    /// it as well, until a driver such as `web::serve_connection` serves it: from then on it
    /// goes by that of the driver, also if the driver gives it back. On one that does not
    /// [keep the system's time](straumr_base::time::keeps_system_time), whatever waits for the
    /// socket looks at it every tenth of a second.
    pub fn accept_with_clock(
        &self,
        socket: TcpStream,
        budget: impl Into<straumr_base::time::Timeout>,
        clock: Arc<dyn straumr_base::time::Clock>,
    ) -> io::Result<Stream> {
        if !straumr_host::BlockingClock::supports(clock.as_ref()) {
            return Err(crate::InvalidSetting::BlockingClock.into());
        }
        let end = crate::time::Deadline::after(straumr_base::time::now(clock.as_ref()), budget);
        let socket = crate::blocking::Socket::new(socket)?.release();
        Stream::accept(
            self.connection(HttpProtocol::Http1),
            Arc::new(socket),
            end,
            clock,
        )
    }

    /// Perform the handshake on any Tokio stream. Put a timeout around it. Only
    /// `http/1.1` is offered, as with [`accept`](Self::accept). This is for a server of your own.
    /// The Tokio server of `web` has `Opening::accept_tls`, also in the hook of
    /// `web::runtime::Server::tcp_with`: that offers HTTP/2 as well, and the server is told what was
    /// settled.
    #[cfg(feature = "tokio")]
    pub async fn accept_async<S>(&self, io: S) -> io::Result<(straumr_tls::TlsStream<S>, Arc<Info>)>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.shake_hands(io, HttpProtocol::Http1).await
    }

    #[cfg(feature = "tokio")]
    pub(crate) async fn shake_hands<S>(
        &self,
        io: S,
        best: HttpProtocol,
    ) -> io::Result<(straumr_tls::TlsStream<S>, Arc<Info>)>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let Offered { conn, best } = self.connection(best);
        let stream = straumr_tls::TlsStream::new_async(io, conn).await?;
        let info = Info::new(stream.connection(), best)?;
        Ok((stream, info))
    }
}

impl Offers {
    fn look(&self) {
        self.aging.look(&**self.all.clock());
    }
}

/// `since` is what is served before.
fn prepare(config: &ServerConfig, since: Option<&Offers>) -> io::Result<Arc<Offers>> {
    config.check_automatic_signing().map_err(invalid)?;
    let http1 = restricted(config.alpn_protocols())?;
    let http1 = config.with_alpn(http1).map_err(invalid)?;
    let all = if config.alpn_protocols().is_empty() {
        http1.clone()
    } else {
        config.clone()
    };
    let own = leaf(config);
    let aging = match since.filter(|since| leaf(&since.all) == own) {
        Some(since) => Arc::clone(&since.aging),
        None => Arc::new(Aging::of(config.identity().identity().validity().clone())),
    };
    Ok(Arc::new(Offers { all, http1, aging }))
}

fn leaf(config: &ServerConfig) -> &[u8] {
    config.identity().identity().chain().leaf()
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_pki::issue::{Issuer, Profile};

    #[test]
    fn a_key_file_never_selects_between_private_keys() {
        let validity = straumr_test_tls::validity();
        let (leaf, key) = Certificate::loopback_server(
            &validity,
            &[straumr_pki::ReferenceName::parse("localhost").unwrap()],
        )
        .unwrap();
        let cert = leaf.to_pem();
        let sec1 = key.to_sec1_pem();
        let pkcs8 = key.to_pkcs8_pem();
        for key in [&sec1, &pkcs8] {
            Identity::from_pem(&cert, key).unwrap();
        }
        for keys in [[&*sec1, &*pkcs8].concat(), [&*pkcs8, &*sec1].concat()] {
            let error = Identity::from_pem(&cert, &keys).err().unwrap();
            assert_eq!(
                IdentityError::of(&error).unwrap().field(),
                IdentityField::PrivateKey
            );
        }
    }

    /// The certificate that is at fault is named, and none is left out in silence.
    #[test]
    fn a_chain_has_every_certificate_of_its_text() {
        use straumr_crypto::der::PemError;
        let validity = straumr_test_tls::validity();
        let new = || {
            Certificate::loopback_server(
                &validity,
                &[straumr_pki::ReferenceName::parse("localhost").unwrap()],
            )
            .unwrap()
        };
        let ((leaf, key), (other, _)) = (new(), new());
        let (leaf, other, key) = (leaf.to_pem(), other.to_pem(), key.to_pkcs8_pem());
        // Joined without a line end, and with the key in the same text.
        let text = format!("{}{other}{}", leaf.trim_end(), &*key);
        let identity = Identity::from_pem(&text, &text).unwrap();
        assert_eq!(identity.certificate_pem(), format!("{leaf}{other}"));

        let begin = "-----BEGIN CERTIFICATE-----";
        let found = Some(PemLabel::TrustedCertificate);
        for (bad, expected) in [
            (
                other.replace(" CERT", " TRUSTED CERT"),
                PemError::OtherLabel { found },
            ),
            (
                other.replace(begin, &format!("# {begin}")),
                PemError::Boundary,
            ),
            (other.replace(begin, &begin[1..]), PemError::Boundary),
            (
                other.replace("-----END", "-----EMD"),
                PemError::Unterminated,
            ),
            (other.replace("MI", "!!"), PemError::Base64),
        ] {
            for (chain, index) in [(format!("{leaf}{bad}"), 1), (format!("{bad}\n{leaf}"), 0)] {
                let error = Identity::from_pem(&chain, &key).err().unwrap();
                let error = IdentityError::of(&error).unwrap();
                assert_eq!(
                    error.field(),
                    IdentityField::Certificate(straumr_pki::IdentityIndex(index))
                );
                assert_eq!(error.source().unwrap().downcast_ref(), Some(&expected));
            }
        }
    }

    #[test]
    fn a_chain_too_large_for_one_message_has_no_faulty_index() {
        let validity = straumr_test_tls::validity();
        let (leaf, key) = Certificate::loopback_server(
            &validity,
            &[straumr_pki::ReferenceName::parse("localhost").unwrap()],
        )
        .unwrap();
        let der = leaf.to_der();
        let key = key.to_pkcs8_der();
        Identity::from_der(vec![der.to_vec()], &key).unwrap();
        let none = Identity::from_der(vec![], &key).err().unwrap();
        assert_eq!(
            IdentityError::of(&none).unwrap().field(),
            IdentityField::MissingChain
        );
        let many = Identity::from_der(vec![der.to_vec(); 257], &key)
            .err()
            .unwrap();
        let error = IdentityError::of(&many).unwrap();
        assert_eq!(error.field(), IdentityField::CertificateChain);
        assert!(matches!(
            error.source().unwrap().downcast_ref(),
            Some(tls::IdentityError::Entries { count: 257, .. })
        ));
        let chain = vec![vec![0u8; 1 << 24]];
        let size = chain[0].len() + 5;
        let error = Identity::from_der(chain, &key).err().unwrap();
        let error = IdentityError::of(&error).unwrap();
        assert_eq!(error.field(), IdentityField::CertificateChain);
        assert_eq!(
            error.source().unwrap().downcast_ref(),
            Some(&tls::IdentityError::ChainTooLarge {
                size,
                maximum: (1 << 24) - (1 << 17)
            })
        );
    }

    fn config_error(error: &io::Error) -> Option<&tls::ConfigError> {
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        error.get_ref()?.downcast_ref()
    }

    /// One with a P-256 key, which the public profile takes and the private one does not.
    fn p256() -> Identity {
        use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
        use straumr_pki::x509::{CertSigner, DistinguishedName};
        let key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
        let validity = straumr_test_tls::validity();
        let name = DistinguishedName::common_name("localhost");
        let signer = CertSigner::Ecdsa(&key);
        let cert = Issuer::self_signed(
            signer,
            Profile::new(
                &name,
                &signer.public_key(),
                &validity,
                1,
                straumr_pki::x509::DeclaredRole::EndEntity,
            )
            .with_names(&straumr_pki::x509::GeneralName::hosts(["localhost"]).unwrap())
            .unwrap(),
        )
        .unwrap();
        Identity::checked(vec![cert.to_der().to_vec()], AnyPrivateKey::Ecdsa(key)).unwrap()
    }

    #[test]
    fn mldsa_identities_load_and_rotate_under_the_chosen_policy() {
        use straumr_crypto::mldsa::ParameterSet;
        use tls::{PrivateAuthentication, PrivateExchange};
        let validity = straumr_test_tls::validity();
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
        let pem = key.to_pkcs8_pem();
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
        let acceptor = Acceptor::private(generated()).unwrap();
        let before = acceptor.offers();
        let refused = Some(&tls::ConfigError::IdentityNotPermitted(
            tls::IdentityRefusal::Tls13(tls::IdentityExclusion::NoScheme),
        ));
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

    /// Does something when nobody holds it any more. It signs nothing.
    struct Device<F: Fn() + Send + Sync>(F);
    impl<F: Fn() + Send + Sync> Drop for Device<F> {
        fn drop(&mut self) {
            (self.0)();
        }
    }
    impl<F: Fn() + Send + Sync> tls::HandshakeSigner for Device<F> {
        fn schemes(&self) -> Vec<straumr_tls::signature_registry::SignatureScheme> {
            vec![straumr_tls::signature_registry::SignatureScheme::ECDSA_SECP384R1_SHA384]
        }
        fn start_sign(
            &self,
            _: straumr_tls::signature_registry::SignatureScheme,
            _: &[u8],
            _: &dyn straumr_base::entropy::EntropySource,
        ) -> Result<Box<dyn tls::SignOp>, tls::SignerFailure> {
            Err(tls::SignerFailure::new(tls::Error::InappropriateState))
        }
    }

    fn generated() -> Identity {
        Identity::self_signed(&["localhost"]).unwrap()
    }

    fn in_a_device(dropped: impl Fn() + Send + Sync + 'static) -> tls::Identity {
        let chain = tls::Identity::from(generated()).chain().as_slice().to_vec();
        tls::Identity::with_signer(chain, Arc::new(Device(dropped))).unwrap()
    }

    /// Nobody is there to sign by hand. A device signs by itself.
    #[test]
    fn a_manual_key_is_refused() {
        let device = in_a_device(|| {});
        let chain = device.chain().as_slice().to_vec();
        let schemes = tls::HandshakeSigner::schemes(&Device(|| {}));
        let manual = tls::Identity::new(chain, SigningKey::External { schemes }).unwrap();
        let config = |identity: tls::Identity| {
            let config = ServerConfig::builder(ServerPolicy::private(), identity);
            config.build().unwrap()
        };
        let refused = |error: io::Error| {
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(
                error.get_ref().unwrap().downcast_ref(),
                Some(&tls::ManualSigner)
            );
        };
        refused(
            Acceptor::with_config(&config(manual.clone()))
                .err()
                .unwrap(),
        );
        let acceptor = Acceptor::with_config(&config(device.clone())).unwrap();
        let before = acceptor.snapshot();
        refused(acceptor.set_identity(manual.clone()).unwrap_err());
        match acceptor.replace(&before, &config(manual)).unwrap_err() {
            ReplaceError::Invalid(error) => refused(error),
            other => panic!("{other:?}"),
        }
        assert!(Arc::ptr_eq(&before.0, &acceptor.offers()));
        acceptor.set_identity(generated()).unwrap();
        acceptor.set_identity(device).unwrap();
    }

    fn named(acceptor: &Acceptor) -> straumr_pki::CertChain {
        let now = acceptor.snapshot();
        now.config().identity().identity().chain().clone()
    }

    /// One chain for the connection and for whoever is told of it, which both can outlive.
    #[test]
    fn the_chain_of_a_client_is_kept_once() {
        use straumr_pki::RootCertStore;
        use tls::{ClientAuth, ClientConfig, ClientPolicy, ProtocolVersion, Trust};
        // A generated one is for servers alone.
        let (server, client) = (generated(), p256());
        let store = |identity: &Identity| {
            let mut roots = RootCertStore::new();
            roots.add_pem(&identity.certificate_pem()).unwrap();
            roots
        };
        let auth =
            ClientAuth::new(store(&client), straumr_tls::tls::ClientAuthMode::Optional).unwrap();
        let config = ServerConfig::builder(ServerPolicy::public(), server.clone());
        let acceptor = Acceptor::with_config(&config.client_auth(auth).build().unwrap()).unwrap();
        let connect = |version, identity: Option<&Identity>| {
            let policy = ClientPolicy::public().versions(&[version]);
            let trust = Trust::roots(store(&server)).unwrap();
            let mut config = ClientConfig::builder(policy, trust).server_name("localhost");
            if let Some(identity) = identity {
                config = config.identity(identity.clone().into());
            }
            let mut near = acceptor.connection(HttpProtocol::Http1).conn;
            let mut far = Connection::client(&config.build().unwrap()).unwrap();
            for _ in 0..4 {
                near.feed(&far.pop()).unwrap();
                far.feed(&near.pop()).unwrap();
            }
            assert!(near.is_handshake_complete() && far.is_handshake_complete());
            near
        };
        for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
            let info = Info::new(&connect(version, None), HttpProtocol::Http1).unwrap();
            assert!(info.client_certificates.is_none());

            let mut near = connect(version, Some(&client));
            let place = |conn: &Connection| conn.peer_certificates().unwrap().as_slice().as_ptr();
            let info = Info::new(&near, HttpProtocol::Http1).unwrap();
            let chain = info.client_certificates.as_ref().unwrap();
            assert_eq!(chain, client.0.chain());
            assert_eq!(chain.as_slice().as_ptr(), place(&near));
            // A connection that has failed still tells who it was, from the same chain.
            near.feed(&[0; 32]).unwrap_err();
            assert_eq!(chain.as_slice().as_ptr(), place(&near));
            drop(near);
            assert_eq!(chain, client.0.chain());
            assert!(format!("{info:?}").contains("client_certificate_count: 1"));
        }
    }

    /// A stream of somebody's says so, and `web::serve_connection` speaks HTTP/1.1. Nothing is read.
    #[cfg(feature = "h2")]
    #[test]
    fn a_blocking_driver_refuses_a_stream_that_has_agreed_on_http2() {
        use crate::web::{App, OpeningError, serve_connection};
        use straumr_base::time::Remaining;
        use straumr_pki::RootCertStore;
        use tls::{ClientConfig, ClientPolicy, Trust};
        struct Says(Arc<Info>);
        impl crate::blocking::Stream for Says {
            fn read_within(
                &mut self,
                _: &mut [u8],
                _: std::time::Duration,
                _: Remaining,
            ) -> io::Result<usize> {
                unreachable!()
            }
            fn write_within(&mut self, _: &[u8], _: Remaining) -> io::Result<usize> {
                unreachable!()
            }
            fn flush_within(&mut self, _: Remaining) -> io::Result<()> {
                unreachable!()
            }
            fn finish_writing(&mut self, _: Remaining) -> io::Result<()> {
                unreachable!()
            }
            fn tls(&self) -> Option<&Arc<Info>> {
                Some(&self.0)
            }
        }
        let own = generated();
        let mut roots = RootCertStore::new();
        roots.add_pem(&own.certificate_pem()).unwrap();
        let trust = Trust::roots(roots).unwrap();
        let client = ClientConfig::builder(ClientPolicy::public(), trust)
            .server_name("localhost")
            .alpn(names(HttpProtocol::Http2.offer()));
        let mut far = Connection::client(&client.build().unwrap()).unwrap();
        let Offered { mut conn, best } =
            Acceptor::new(own).unwrap().connection(HttpProtocol::Http2);
        for _ in 0..4 {
            conn.feed(&far.pop()).unwrap();
            far.feed(&conn.pop()).unwrap();
        }
        let info = Info::new(&conn, best).unwrap();
        assert_eq!(info.alpn, Some(HttpProtocol::Http2));
        let (app, cfg) = (App::default(), Default::default());
        let served = serve_connection(
            Says(info),
            &app,
            cfg,
            Default::default(),
            Default::default(),
        );
        let ended = served.err().unwrap();
        let settled = (ended.phase, ended.cause);
        assert_eq!(
            settled,
            (crate::Phase::Setup, crate::FailureCause::Application)
        );
        assert_eq!(
            ended.error.get_ref().unwrap().downcast_ref(),
            Some(&OpeningError::Unoffered)
        );

        // Our own side cannot have selected what it did not offer, and that is no fault of a peer's.
        // An application that has left HTTP/2 out does not offer it, whatever its driver speaks.
        let http1 = ServerConfig::builder(ServerPolicy::public(), generated());
        let http1 = http1.alpn(names(HttpProtocol::Http1.offer())).build();
        let http1 = Acceptor::with_config(&http1.unwrap()).unwrap();
        let narrowed = http1.connection(HttpProtocol::Http2).best;
        assert_eq!(narrowed, HttpProtocol::Http1);
        let fault = Info::new(&conn, narrowed).err().unwrap();
        assert!(SelectionFault::is(&fault));
        assert_eq!(
            crate::FailureCause::wire(&fault),
            crate::FailureCause::Internal
        );
    }

    /// Both offers of an acceptor are what it was given, but for their protocols.
    #[test]
    fn an_acceptor_builds_nothing_of_a_configuration() {
        let offers = |config: &ServerConfig| {
            let offers = Acceptor::with_config(config).unwrap().offers();
            for offer in [&offers.all, &offers.http1] {
                let (own, given) = (offer.identity(), config.identity());
                assert!(std::ptr::eq(own, given), "it has an identity of its own");
            }
            let of = |config: &ServerConfig| config.alpn_protocols().to_vec();
            (of(&offers.all), of(&offers.http1))
        };
        let config = ServerConfig::builder(ServerPolicy::public(), generated());
        let config = config.build().unwrap();
        let h1 = b"http/1.1".to_vec();
        #[cfg(feature = "h2")]
        let h2 = b"h2".to_vec();
        let only = vec![h1.clone()];
        for given in [
            vec![],
            only.clone(),
            vec![h1.clone(), h1.clone()],
            #[cfg(feature = "h2")]
            vec![h2.clone(), h1.clone()],
            #[cfg(feature = "h2")]
            vec![h1, h2],
        ] {
            let all = if given.is_empty() { &only } else { &given };
            let expected = (all.clone(), only.clone());
            assert_eq!(offers(&config.with_alpn(given).unwrap()), expected);
        }
    }

    /// Not even one that is served again in the end.
    #[test]
    fn a_snapshot_counts_until_the_next_change() {
        let acceptor = Acceptor::new(generated()).unwrap();
        let first = acceptor.snapshot();
        // Nor does one that is refused make the others old.
        let is_changed = |acceptor: &Acceptor, since: &Snapshot| {
            let before = acceptor.offers();
            let result = acceptor.replace(since, since.config());
            assert!(matches!(result, Err(ReplaceError::Changed)));
            assert!(Arc::ptr_eq(&before, &acceptor.offers()));
        };
        // The same configuration, and still somebody else.
        let other = Acceptor::with_config(first.config()).unwrap();
        is_changed(&other, &first);
        assert_ne!(
            first.identity_generation(),
            other.snapshot().identity_generation()
        );

        acceptor.clone().replace(&first, first.config()).unwrap();
        let second = acceptor.snapshot();
        assert_eq!(first.identity_generation(), second.identity_generation());
        is_changed(&acceptor, &first);
        acceptor.set_identity(generated()).unwrap();
        is_changed(&acceptor, &second);
        assert_ne!(
            acceptor.snapshot().identity_generation(),
            second.identity_generation()
        );

        // What can never be served is told as that.
        let before = acceptor.offers();
        let odd = first.config().to_builder().alpn(vec![b"h2".to_vec()]);
        let error = acceptor.replace(&first, &odd.build().unwrap()).unwrap_err();
        let ReplaceError::Invalid(error) = error else {
            panic!("{error:?}")
        };
        #[cfg(feature = "h2")]
        let missing = crate::InvalidSetting::Http11Missing;
        #[cfg(not(feature = "h2"))]
        let missing = crate::InvalidSetting::UnknownProtocol;
        assert_eq!(crate::InvalidSetting::of(&error), Some(missing));
        assert!(Arc::ptr_eq(&before, &acceptor.offers()));
    }

    #[test]
    fn a_new_identity_keeps_what_is_replaced_meanwhile() {
        let acceptor = Acceptor::new(generated()).unwrap();
        let new = tls::Identity::from(generated());
        let tries = std::cell::Cell::new(0);
        let change = acceptor.change(|config| {
            tries.set(tries.get() + 1);
            if tries.get() == 1 {
                let now = acceptor.snapshot();
                let http1 = now.config().to_builder().alpn(vec![]).build()?;
                acceptor.replace(&now, &http1).unwrap();
            }
            config.to_builder().identity(new.clone()).build()
        });
        change.unwrap();
        assert_eq!(tries.get(), 2);
        assert_eq!(&named(&acceptor), new.chain());
        let now = acceptor.snapshot();
        assert_eq!(now.config().alpn_protocols(), [b"http/1.1"]);
    }

    /// Whatever its end does, handshakes do not wait for it.
    #[test]
    fn a_device_is_let_go_outside_the_lock() {
        use std::sync::{OnceLock, mpsc};
        for conditional in [false, true] {
            let place = Arc::new(OnceLock::<Acceptor>::new());
            let (said, free) = mpsc::channel();
            let device = {
                let place = Arc::clone(&place);
                in_a_device(move || {
                    let acceptor = place.get().unwrap();
                    said.send(acceptor.0.try_lock().is_some()).unwrap();
                })
            };
            let config = ServerConfig::builder(ServerPolicy::public(), device);
            let acceptor = Acceptor::with_config(&config.build().unwrap()).unwrap();
            place.set(acceptor.clone()).ok().unwrap();
            if conditional {
                let now = acceptor.snapshot();
                let next = now.config().to_builder().identity(generated());
                acceptor.replace(&now, &next.build().unwrap()).unwrap();
                assert!(free.try_recv().is_err(), "the snapshot has it still");
                drop(now);
            } else {
                acceptor.set_identity(generated()).unwrap();
            }
            assert_eq!(free.try_recv(), Ok(true));
        }
    }
}
