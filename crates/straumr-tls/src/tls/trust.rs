//! Whom a client takes for the server it asked for, and whom a server takes for a client.
//!
//! Each is one value that is chosen whole, so that no result depends on the order in which
//! its parts were set, and none of them can be empty because somebody forgot the roots.
//! What only some kinds of trust can use is set on the types of those kinds, so nobody can set
//! it where it would be ignored.

use alloc::sync::Arc;

use super::CertificateVerifier;
use super::config::CertificateMessageLimit;
use crate::x509::Time;
use straumr_pki::{CertificatePolicy, ChainRules, CrlStore, DistrustList, RootCertStore};

/// A trust store must have at least one anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmptyRoots;
impl core::fmt::Display for EmptyRoots {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("there is no root certificate to trust a peer by")
    }
}
impl core::error::Error for EmptyRoots
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for EmptyRoots {}

/// How a client decides whether a server is the one it asked for.
///
/// It has exactly one source: [`roots`](Self::roots) for the verification of this crate,
/// `system` for that of the machine, [`platform_verifier`](Self::platform_verifier) for one
/// of the caller's, or [none at all](Self::dangerously_accept_invalid_certificates). It is
/// cheap to clone.
///
/// CRLs, a verifier beside the roots, a request for a stapled CRL and a fixed time of
/// verification belong to the kinds of trust that use them, [`RootTrust`] and [`SoleVerifier`],
/// which convert into this. There is no place to set them on another kind.
///
/// ```
/// use straumr_pki::RootCertStore;
/// use straumr_tls::tls::{EmptyRoots, Trust};
/// // A root file with nothing in it is found here, and not by the first server.
/// assert_eq!(Trust::roots(RootCertStore::new()).err(), Some(EmptyRoots));
/// ```
#[derive(Clone)]
pub struct Trust(Arc<ServerAuth>);

pub(crate) use straumr_pki::NameCheck;

type Check = Arc<dyn CertificateVerifier>;

#[derive(Clone)]
pub(crate) enum ServerAuth {
    Builtin(RootTrust),
    /// The verifier of this machine, which also says what path it chose.
    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    System {
        machine: Arc<straumr_pki::system::Machine>,
        names: NameCheck,
    },
    /// A verifier of the caller's in place of the path check, which gives its verdict and no
    /// more.
    Opaque {
        verifier: Check,
        names: NameCheck,
    },
    Sole(SoleVerifier),
    Unchecked,
}

impl ServerAuth {
    pub(crate) fn blocks(&self) -> bool {
        match self {
            Self::Builtin(trust) => trust.anchored.blocks(),
            #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
            Self::System { machine, .. } => machine.blocks(),
            Self::Opaque { verifier, .. } => verifier.blocks(),
            Self::Sole(sole) => sole.verifier.blocks(),
            Self::Unchecked => false,
        }
    }
    /// Whether the certificate is compared with a name, or a name decides what is trusted.
    pub(crate) fn requires_name(&self) -> bool {
        self.names().is_some()
    }
    /// `None` where nothing is checked against a name. Nobody asked for the exemption there
    /// either.
    pub(crate) fn names(&self) -> Option<NameCheck> {
        match self {
            Self::Builtin(trust) => Some(trust.names),
            #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
            Self::System { names, .. } => Some(*names),
            Self::Opaque { names, .. } => Some(*names),
            Self::Sole(_) | Self::Unchecked => None,
        }
    }
    /// Whether a client asks for OCSP responses. It has to refuse the server over one
    /// it asked for that does not satisfy it (RFC 6066 §8), so not if the built-in
    /// check could judge none: a certificate trusted as itself has no issuer that
    /// could sign one. A server that staples it unasked breaks the protocol.
    pub(crate) fn requests_ocsp(&self) -> bool {
        match self {
            Self::Builtin(trust) => trust.anchored.has_issuer(),
            _ => true,
        }
    }
    pub(crate) fn requests_stapled_crl(&self) -> bool {
        match self {
            Self::Builtin(trust) => trust.request_stapled_crl,
            Self::Sole(sole) => sole.request_stapled_crl,
            _ => false,
        }
    }
}

/// What the built-in verification judges a chain by, of a server and of a client alike, but for
/// the rules, which are those of the policy.
#[derive(Clone)]
pub(crate) struct Anchored {
    /// With at least one anchor.
    roots: RootCertStore,
    distrust: DistrustList,
    crls: CrlStore,
    /// Asked after the check, and can only refuse more.
    pub(crate) verifier: Option<Check>,
    /// In place of what the clock says.
    pub(crate) time: Option<Time>,
}

impl Anchored {
    fn over(roots: RootCertStore) -> Self {
        Self {
            roots,
            distrust: DistrustList::new(),
            crls: CrlStore::new(),
            verifier: None,
            time: None,
        }
    }
    fn has_issuer(&self) -> bool {
        self.roots.has_issuer(&self.distrust)
    }
    pub(crate) fn blocks(&self) -> bool {
        self.verifier.as_ref().is_some_and(|v| v.blocks())
    }
    /// For the check of a chain that was received.
    pub(crate) fn under<'a>(&'a self, rules: &'a ChainRules) -> straumr_pki::Trust<'a> {
        straumr_pki::Trust::new(&self.roots, &self.distrust, &self.crls, rules)
    }
    /// The same to give away.
    pub(crate) fn policy(&self, rules: &ChainRules) -> CertificatePolicy {
        CertificatePolicy::configured(
            self.roots.clone(),
            self.distrust.clone(),
            self.crls.clone(),
            rules.clone(),
        )
    }
    fn show(&self, f: &mut core::fmt::DebugStruct<'_, '_>) {
        f.field("distrust", &!self.distrust.is_empty())
            .field("crls", &!self.crls.is_empty())
            .field("certificate_verifier", &self.verifier.is_some())
            .field("verification_time", &self.time.is_some());
    }
}

/// The settings of [`Anchored`] for whom a client trusts and for whom a server does.
macro_rules! anchored_settings {
    ($trust:ident) => {
        impl $trust {
            /// Other roots and pins in place of all those before. Everything else stays: the
            /// distrust list, CRLs, verifier, time and the other settings. This is how to
            /// exchange the roots of a running program. A new value has only what it is given.
            pub fn with_roots(mut self, roots: RootCertStore) -> Result<Self, EmptyRoots> {
                self.anchored.roots = anchored(roots)?;
                Ok(self)
            }

            /// Refuses the keys and certificates on this list, wherever they are in the peer's
            /// chain, in place of those before. To add an entry, start from a clone of
            /// [`distrusted`](Self::distrusted).
            #[must_use = "it returns the changed trust"]
            pub fn distrust(mut self, list: DistrustList) -> Self {
                self.anchored.distrust = list;
                self
            }

            /// Installs CRLs, consulted when the peer's chain is validated, in place of those
            /// before.
            #[must_use = "it returns the changed trust"]
            pub fn crls(mut self, store: CrlStore) -> Self {
                self.anchored.crls = store;
                self
            }

            /// Installs a [`CertificateVerifier`] that can refuse the peer's certificate with
            /// an alert of its choosing, after the built-in checks passed.
            #[must_use = "it returns the changed trust"]
            pub fn certificate_verifier(mut self, verifier: Arc<dyn CertificateVerifier>) -> Self {
                self.anchored.verifier = Some(verifier);
                self
            }

            /// Leaves the peer to the built-in checks alone again.
            #[must_use = "it returns the changed trust"]
            pub fn without_certificate_verifier(mut self) -> Self {
                self.anchored.verifier = None;
                self
            }

            /// Checks certificates and revocation as of this instant. The clock of the
            /// configuration is not asked then, nor is one that a driver puts in its place.
            #[must_use = "it returns the changed trust"]
            pub fn verification_time(mut self, time: Time) -> Self {
                self.anchored.time = Some(time);
                self
            }

            /// Checks at the time of each handshake again, by the clock of the configuration.
            #[must_use = "it returns the changed trust"]
            pub fn at_current_time(mut self) -> Self {
                self.anchored.time = None;
                self
            }

            /// The instant that [`verification_time`](Self::verification_time) has fixed.
            pub fn fixed_time(&self) -> Option<Time> {
                self.anchored.time
            }

            /// The roots and pins that it was given.
            pub fn root_store(&self) -> &RootCertStore {
                &self.anchored.roots
            }

            /// What is refused whatever the roots say, see [`distrust`](Self::distrust).
            pub fn distrusted(&self) -> &DistrustList {
                &self.anchored.distrust
            }
        }
    };
}
anchored_settings!(RootTrust);
anchored_settings!(ClientAuth);

/// Trust in servers by the verification of this crate, with everything that goes with that. It
/// converts into a [`Trust`], and [`Trust::as_roots`] gives it back.
///
/// ```
/// use std::sync::Arc;
/// use straumr_pki::{CrlStore, RootCertStore};
/// use straumr_tls::tls::{ClientConfig, ClientPolicy, ConfigError, EmptyRoots, RootTrust};
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let (root, _) = straumr_pki::x509::Certificate::loopback_server(
/// #     &straumr_pki::x509::Validity::new(
/// #         straumr_pki::x509::Time::utc(2026, 1, 1, 0, 0, 0),
/// #         straumr_pki::x509::Time::utc(2027, 1, 1, 0, 0, 0))?, &[])?;
/// # let mut roots = RootCertStore::new();
/// # roots.add_der(root.to_der())?;
/// # let newer = roots.clone();
/// let trust = RootTrust::new(roots)?.crls(CrlStore::new());
/// let config = ClientConfig::builder(ClientPolicy::public(), trust).build()?;
/// // Other roots later, and the rest as it was.
/// let trust = config.trust().as_roots().expect("made of roots").clone();
/// let config = config.to_builder().trust(trust.with_roots(newer)?).build()?;
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct RootTrust {
    pub(crate) anchored: Anchored,
    pub(crate) names: NameCheck,
    request_stapled_crl: bool,
}

impl RootTrust {
    /// The verification of this crate with these roots and pins.
    ///
    /// A store that holds no certificate is [`EmptyRoots`].
    pub fn new(roots: RootCertStore) -> Result<Self, EmptyRoots> {
        Ok(Self::over(anchored(roots)?))
    }

    fn over(roots: RootCertStore) -> Self {
        Self {
            anchored: Anchored::over(roots),
            names: NameCheck::Required,
            request_stapled_crl: false,
        }
    }

    /// Ask a TLS 1.3 server to staple a CRL to its certificate, off
    /// by default. The extension is this crate's own, so only a server of this
    /// crate with a [`stapled_crl`](super::ServerIdentity::stapled_crl) answers. TLS 1.2 has
    /// no place for it.
    ///
    /// This is a request and no more: a server that sends none is accepted. The
    /// verification counts one that is sent beside
    /// [`crls`](Self::crls), and refuses a server that passes every other check
    /// but sends one that cannot be read, with
    /// [`CertificateReason::StapledCrl`](straumr_pki::CertificateReason::StapledCrl).
    #[must_use = "it returns the changed trust"]
    pub fn request_stapled_crl(mut self, request: bool) -> Self {
        self.request_stapled_crl = request;
        self
    }
}

impl From<RootTrust> for Trust {
    fn from(trust: RootTrust) -> Self {
        Self::of(ServerAuth::Builtin(trust))
    }
}

/// Trust in whatever server a verifier of the caller's accepts, with every other check of the
/// certificate off. It converts into a [`Trust`].
///
/// [`Trust::platform_verifier`] still checks the leaf and the name here before it asks. This does
/// not: the verifier has everything to do that
/// [`dangerously_accept_invalid_certificates`](Trust::dangerously_accept_invalid_certificates)
/// leaves undone, the chain, its validity, revocation and the name. [`PeerCertificates::verify_with`]
/// does it all with a [`CertificatePolicy`] of your choice. The rule for
/// [`issuers`](super::ClientPolicy::issuers) of the policy of the connection is not applied
/// either, so give it to that one too. The key of the leaf and the handshake signature are held to the
/// policy of the connection in any case. The private profile does not permit this.
///
/// [`PeerCertificates::verify_with`]: super::PeerCertificates::verify_with
#[derive(Clone)]
pub struct SoleVerifier {
    pub(crate) verifier: Check,
    request_stapled_crl: bool,
    pub(crate) time: Option<Time>,
}

impl SoleVerifier {
    /// Leave servers to `verifier` alone.
    pub fn dangerously_trust(verifier: Arc<dyn CertificateVerifier>) -> Self {
        Self {
            verifier,
            request_stapled_crl: false,
            time: None,
        }
    }

    /// As [`RootTrust::request_stapled_crl`], for the verifier to judge. See
    /// [`PeerCertificates::stapled_crl`](super::PeerCertificates::stapled_crl).
    #[must_use = "it returns the changed trust"]
    pub fn request_stapled_crl(mut self, request: bool) -> Self {
        self.request_stapled_crl = request;
        self
    }

    /// The instant that the verifier is to judge at, see
    /// [`PeerCertificates::verification_time`](super::PeerCertificates::verification_time). The
    /// clock of the configuration is not asked then, nor is one that a driver puts in its place.
    #[must_use = "it returns the changed trust"]
    pub fn verification_time(mut self, time: Time) -> Self {
        self.time = Some(time);
        self
    }
}

impl From<SoleVerifier> for Trust {
    fn from(sole: SoleVerifier) -> Self {
        Self::of(ServerAuth::Sole(sole))
    }
}

/// Fails for a store without an anchor, by which every peer would be of an unknown issuer.
/// Whether those that it has are distrusted is not asked.
fn anchored(roots: RootCertStore) -> Result<RootCertStore, EmptyRoots> {
    if roots.is_empty() {
        return Err(EmptyRoots);
    }
    Ok(roots)
}

impl Trust {
    /// Authenticate the server as this machine would, in one line on every platform:
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use straumr_pki::SystemTrust;
    /// use straumr_tls::tls::{ClientConfig, ClientPolicy, Trust};
    /// let trust = Trust::system(&SystemTrust::new()?);
    /// let config = ClientConfig::builder(ClientPolicy::public(), trust)
    ///     .server_name("example.com").build()?;
    /// # Ok(()) }
    /// ```
    ///
    /// To reach a server whose certificate is for another name, follow it with
    /// [`dangerously_accept_invalid_hostnames`](Self::dangerously_accept_invalid_hostnames).
    /// Everything else still counts, including what the machine trusts or distrusts for that
    /// name in particular. On macOS this relies on the layout of the list of faults
    /// Security.framework gives, which Apple does not document. A list that looks different is a
    /// refusal.
    ///
    /// Other settings about trust, such as CRLs or a fixed time, have no place where Windows
    /// or macOS decides. Elsewhere this is trust in the installed roots, and
    /// [`as_roots`](Self::as_roots) gives them to whoever wants to set more.
    ///
    /// On Windows and macOS a policy that permits less on certificates than the public
    /// profile, such as the private one, makes
    /// [`ClientConfigBuilder::build`](super::ClientConfigBuilder::build) fail with
    /// [`PlatformVerifierConflict`](super::ConfigError::PlatformVerifierConflict):
    /// what the system knows of revocation and of its own trust lists cannot be held to it.
    /// The rule for [`issuers`](super::ClientPolicy::issuers) is applied everywhere.
    #[cfg(feature = "system-trust")]
    pub fn system(trust: &straumr_pki::SystemTrust) -> Self {
        match trust.verifier() {
            #[cfg(any(windows, target_os = "macos"))]
            straumr_pki::system::SystemVerifier::Platform(machine) => Self::machine(machine),
            #[cfg(not(any(windows, target_os = "macos")))]
            straumr_pki::system::SystemVerifier::Installed(roots) => Self::installed(roots),
        }
    }
    /// Authenticate servers with the roots selected by the enabled features.
    /// Loading fails when there is no usable root.
    pub fn configured() -> Result<Self, straumr_pki::RootsError> {
        Self::roots(RootCertStore::configured()?).map_err(|_| straumr_pki::RootsError::NoSource)
    }

    /// The verification of this crate, with these roots and pins: a [`RootTrust`] that nothing
    /// else is set on.
    ///
    /// A store that holds no certificate is [`EmptyRoots`].
    pub fn roots(roots: RootCertStore) -> Result<Self, EmptyRoots> {
        RootTrust::new(roots).map(Self::from)
    }

    /// The same for what a [`SystemTrust`](straumr_pki::SystemTrust) has loaded. It holds a root,
    /// or there would be none.
    #[cfg(all(feature = "system-trust", not(any(windows, target_os = "macos"))))]
    pub(crate) fn installed(roots: RootCertStore) -> Self {
        debug_assert!(!roots.is_empty());
        RootTrust::over(roots).into()
    }

    /// The roots with all that was set on them, if the verification of this crate decides, to
    /// change some of it and keep the rest.
    ///
    /// `None` if the system, a verifier in place of this crate or nobody decides. The trust of
    /// `Trust::system` is `None` on Windows and macOS, and the installed roots elsewhere. A program that
    /// has to have CRLs, say, fails on `None`: to go on with the trust as it was would leave
    /// them out.
    pub fn as_roots(&self) -> Option<&RootTrust> {
        match self.auth() {
            ServerAuth::Builtin(trust) => Some(trust),
            _ => None,
        }
    }

    /// Delegates server trust, time and revocation to a verifier of the caller's.
    /// TLS checks leaf syntax, usage, SAN and proof of possession, and holds the key of
    /// the leaf and its handshake signature to the policy.
    ///
    /// The algorithms and the revocation of the chain are the verifier's business, and
    /// nobody else knows the path that it accepted. So a
    /// rule for issuers that refuses anything and a policy that permits less on
    /// certificates than the public profile are [`crate::tls::ConfigError::PlatformVerifierConflict`]
    /// when the configuration is built.
    pub fn platform_verifier(verifier: Arc<dyn CertificateVerifier>) -> Self {
        Self::of(ServerAuth::Opaque {
            verifier,
            names: NameCheck::Required,
        })
    }

    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    pub(crate) fn machine(machine: Arc<straumr_pki::system::Machine>) -> Self {
        Self::of(ServerAuth::System {
            machine,
            names: NameCheck::Required,
        })
    }

    /// Disables authentication of the peer. Exposes traffic to active interception.
    /// None of the chain, its validity, revocation and the server's name is checked, so
    /// use this only with a pin that is checked in another way. A verifier that checks
    /// one goes into a [`SoleVerifier`] instead.
    ///
    /// The policy still decides about the key of the leaf and the handshake signature, and
    /// its rule for issuers is not applied. The private profile does not permit this:
    /// [`crate::tls::ConfigError::NotInProfile`].
    pub fn dangerously_accept_invalid_certificates() -> Self {
        Self::of(ServerAuth::Unchecked)
    }

    /// The same, and it accepts a certificate issued for another name. Anyone who holds a
    /// certificate that this trusts, for any name at all, can then read and change the
    /// traffic. With public roots that is anyone.
    ///
    /// Only the comparison with the server name is dropped, DNS name or IP
    /// address. Every other check still counts: chain, validity, usage and revocation, and
    /// with a platform verifier what the platform trusts or distrusts. That verifier is told
    /// through [`PeerCertificates::name_exempt()`](super::PeerCertificates::name_exempt()). The server name is
    /// still required, and a DNS name is still sent as SNI.
    ///
    /// It holds for every connection made from the configuration, whatever name
    /// [`ClientConfig::with_server_name`](super::ClientConfig::with_server_name) gives it,
    /// so keep a separate configuration for the server that needs it. The private
    /// profile does not permit it.
    ///
    /// Where [no certificate is checked](Self::dangerously_accept_invalid_certificates) this
    /// changes nothing. It does not bring the check of the chain back.
    #[must_use = "it returns the changed trust"]
    pub fn dangerously_accept_invalid_hostnames(mut self) -> Self {
        match Arc::make_mut(&mut self.0) {
            ServerAuth::Builtin(trust) => trust.names = NameCheck::Exempt,
            #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
            ServerAuth::System { names, .. } => *names = NameCheck::Exempt,
            ServerAuth::Opaque { names, .. } => *names = NameCheck::Exempt,
            // A wrong name passes already. To a sole verifier it stays the only check there is.
            ServerAuth::Sole(_) | ServerAuth::Unchecked => {}
        }
        self
    }

    fn of(auth: ServerAuth) -> Self {
        Self(Arc::new(auth))
    }

    pub(crate) fn auth(&self) -> &ServerAuth {
        &self.0
    }
}

impl core::fmt::Debug for Trust {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let auth = self.auth();
        let mut out = f.debug_struct("Trust");
        let source = match auth {
            ServerAuth::Builtin(_) => "roots",
            #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
            ServerAuth::System { .. } => "platform",
            ServerAuth::Opaque { .. } => "platform",
            ServerAuth::Sole(_) => "verifier",
            ServerAuth::Unchecked => "unchecked",
        };
        out.field("source", &source)
            .field("checks_name", &(auth.names() == Some(NameCheck::Required)));
        match auth {
            ServerAuth::Builtin(trust) => trust.anchored.show(&mut out),
            ServerAuth::Sole(sole) => {
                out.field("verification_time", &sole.time.is_some());
            }
            _ => {}
        }
        out.field("request_stapled_crl", &auth.requests_stapled_crl())
            .finish()
    }
}

/// What to do if a client sends no certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuthMode {
    Required,
    Optional,
}

/// Client-authentication policy for a server (mTLS), with everything that clients are judged by.
/// What it is given counts for clients that show a certificate. To change some of it in a
/// configuration, start from a clone of [`ServerConfig::client_auth`](super::ServerConfig::client_auth).
#[derive(Clone)]
pub struct ClientAuth {
    pub(crate) anchored: Anchored,
    mode: ClientAuthMode,
    pub(crate) certificate_message: CertificateMessageLimit,
}

impl ClientAuth {
    /// Whether a client without a certificate is refused.
    pub fn required(&self) -> bool {
        self.mode == ClientAuthMode::Required
    }

    /// Asks clients for a certificate that leads to one of `roots`.
    ///
    /// In required mode, a client without one is refused, with `certificate_required` in
    /// TLS 1.3 and `handshake_failure` in TLS 1.2. Otherwise it is served as an anonymous one.
    /// A certificate that is shown has to be good in either case, so a store that holds none
    /// is [`EmptyRoots`] in either case.
    pub fn new(roots: RootCertStore, mode: ClientAuthMode) -> Result<Self, EmptyRoots> {
        Ok(Self {
            anchored: Anchored::over(anchored(roots)?),
            mode,
            certificate_message: CertificateMessageLimit::DEFAULT,
        })
    }

    /// How long the Certificate message of a client may be, as
    /// [`ClientConfigBuilder::max_certificate_message`](super::ClientConfigBuilder::max_certificate_message)
    /// says for that of a server. Until it has sent one, nobody knows who the client is, so
    /// each connection that is accepted can make the server keep that much.
    #[must_use = "it returns the changed policy"]
    pub fn max_certificate_message(mut self, limit: CertificateMessageLimit) -> Self {
        self.certificate_message = limit;
        self
    }
}

impl core::fmt::Debug for ClientAuth {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut out = f.debug_struct("ClientAuth");
        out.field("mode", &self.mode);
        self.anchored.show(&mut out);
        out.field("max_certificate_message", &self.certificate_message.bytes())
            .finish()
    }
}

/// A root that no peer in any test leads to.
#[cfg(test)]
pub(crate) fn a_strangers_root() -> RootCertStore {
    use crate::x509::{CertSigner, Certificate, DistinguishedName};
    let validity = crate::test_dates::validity();
    let key = crate::test_util::p384_key(b"a stranger's root");
    let (signer, name) = (
        CertSigner::Ecdsa(&key),
        DistinguishedName::common_name("a stranger"),
    );
    let root = Certificate::fixture_self_hosts(
        &signer,
        &name,
        &validity,
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(root.to_der()).unwrap();
    roots
}

#[cfg(test)]
impl Trust {
    /// For a configuration that meets nobody it trusts, or nobody at all.
    pub(crate) fn in_a_stranger() -> Self {
        Self::roots(a_strangers_root()).unwrap()
    }
    /// Also over a store without an anchor, by which nobody is trusted.
    pub(crate) fn over(roots: RootCertStore) -> Self {
        RootTrust::over(roots).into()
    }
    /// Changes the settings of a trust in roots.
    pub(crate) fn change(&mut self, by: impl FnOnce(RootTrust) -> RootTrust) {
        *self = by(self.as_roots().expect("trust in roots").clone()).into();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_store_without_an_anchor_is_no_trust() {
        let refused = Some(EmptyRoots);
        assert_eq!(Trust::roots(RootCertStore::new()).err(), refused);
        for mode in [ClientAuthMode::Required, ClientAuthMode::Optional] {
            assert_eq!(ClientAuth::new(RootCertStore::new(), mode).err(), refused);
        }
        // Nor is that an exchange.
        let trust = RootTrust::new(a_strangers_root()).unwrap();
        assert_eq!(trust.with_roots(RootCertStore::new()).err(), refused);
    }

    /// Two settings that the user of a program may both have chosen come to the same,
    /// whatever was said about names.
    #[test]
    fn the_exemption_of_names_never_changes_the_source() {
        let unchecked = Trust::dangerously_accept_invalid_certificates();
        let both = unchecked.dangerously_accept_invalid_hostnames();
        assert!(matches!(both.auth(), ServerAuth::Unchecked));
        assert_eq!(both.auth().names(), None);

        let roots = Trust::in_a_stranger();
        let lax = roots.clone().dangerously_accept_invalid_hostnames();
        assert!(matches!(lax.auth(), ServerAuth::Builtin(_)));
        assert_eq!(
            lax.as_roots().map(|trust| trust.root_store().len()),
            Some(1)
        );
        assert_eq!(lax.auth().names(), Some(NameCheck::Exempt));
        // Its copy was made before.
        assert_eq!(roots.auth().names(), Some(NameCheck::Required));
    }
}
