//! Whom a client takes for the server it asked for, and whom a server takes for a client.
//!
//! Each is one value that is chosen whole, so that no result depends on the order in which
//! its parts were set, and none of them can be empty because somebody forgot the roots.

use alloc::sync::Arc;

use super::config::{CertificateMessageLimit, ConfigError};
use super::pki::RootCertStore;
use super::{
    AlertDescription, CertificateError, CertificateReason, CertificateVerification,
    CertificateVerifier, Error, InternalFault, VerifierError,
};

/// How a client decides whether a server is the one it asked for.
///
/// It has exactly one source: [`roots`](Self::roots) for the verification of this crate,
/// `system` for that of the machine, [`platform_verifier`](Self::platform_verifier) for one
/// of the caller's, or [none at all](Self::dangerously_accept_invalid_certificates). It is
/// cheap to clone.
///
/// ```
/// use straumr_tls::tls::{ConfigError, RootCertStore, Trust};
/// // A root file with nothing in it is found here, and not by the first server.
/// assert_eq!(Trust::roots(RootCertStore::new()).err(), Some(ConfigError::NoTrust));
/// ```
#[derive(Clone)]
pub struct Trust(Arc<ServerAuth>);

/// Whether a server certificate must be for the name the client asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NameCheck {
    Required,
    /// Set by [`Trust::dangerously_accept_invalid_hostnames`] alone.
    Exempt,
}

#[derive(Clone)]
pub(crate) enum ServerAuth {
    Builtin {
        /// With at least one anchor.
        roots: RootCertStore,
        names: NameCheck,
    },
    Dangerous,
    Platform {
        verifier: PlatformVerifier,
        names: NameCheck,
    },
}

/// Who decides about a server in place of the built-in path check.
#[derive(Clone)]
pub(crate) enum PlatformVerifier {
    /// A verifier of the caller's, which gives its verdict and no more.
    Opaque(Arc<dyn CertificateVerifier>),
    /// The verifier of this machine, which also says what path it chose.
    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    System(Arc<crate::system::Machine>),
}

impl PlatformVerifier {
    /// Whether the rules for the issuers of a path can be applied to its verdict.
    pub(super) fn tells_the_path(&self) -> bool {
        match self {
            Self::Opaque(_) => false,
            #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
            Self::System(_) => true,
        }
    }
}

impl ServerAuth {
    #[cfg(any(test, feature = "ureq"))]
    pub(crate) fn name_check(&self) -> NameCheck {
        match self {
            Self::Builtin { names, .. } | Self::Platform { names, .. } => *names,
            // Nothing is checked, but nobody asked for the exemption either.
            Self::Dangerous => NameCheck::Required,
        }
    }
    #[cfg(test)]
    /// What the built-in verification trusts, where there is any.
    pub(crate) fn roots(&self) -> Option<&RootCertStore> {
        match self {
            Self::Builtin { roots, .. } => Some(roots),
            Self::Dangerous | Self::Platform { .. } => None,
        }
    }
}

/// A platform verifier with what the configuration adds to it.
struct Platform {
    verifier: PlatformVerifier,
    /// The signatures this configuration accepts. They judge the path that the system
    /// accepted, and tell whether the leaf of a refused one signed itself.
    policy: crate::signature_registry::SignaturePolicy,
    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    issuers: super::IssuerPolicy,
}
impl Platform {
    /// The answer of a verifier that cannot say that a leaf signed itself. Look at the
    /// certificate then, but only for an answer that is about the chain as a whole or about
    /// its leaf, and that says no more than that the issuer is unknown.
    fn explained(&self, leaf: &[u8], answer: VerifierError) -> VerifierError {
        match answer {
            VerifierError::Refused(refusal)
                if issuer_unknown(&refusal)
                    && crate::x509::StrictCertificate::read(leaf)
                        .is_ok_and(|c| super::pki::is_self_signed(&c, &self.policy)) =>
            {
                VerifierError::Refused(
                    refusal
                        .with_reason(CertificateReason::SelfSigned)
                        .at(crate::tls::ChainIndex(0)),
                )
            }
            answer => answer,
        }
    }
}
impl CertificateVerifier for Platform {
    fn blocks(&self) -> bool {
        match &self.verifier {
            PlatformVerifier::Opaque(verifier) => verifier.blocks(),
            #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
            PlatformVerifier::System(machine) => machine.blocks(),
        }
    }
    fn verify(&self, peer: &super::PeerCertificates<'_>) -> Result<(), VerifierError> {
        let leaf = peer.chain.leaf();
        let explained = |answer| self.explained(leaf, answer);
        match &self.verifier {
            PlatformVerifier::Opaque(verifier) => {
                // Not reached without one: `Connection::client` refuses a configuration that
                // needs a name and has none. It is never the fault of the certificate.
                let server = peer
                    .server()
                    .ok_or_else(|| Error::from(InternalFault::VerifierRole))?;
                let name = server.name.ok_or(Error::MissingServerName)?;
                // Nobody tells what a verifier of the caller's trusts.
                super::pki::platform_leaf(leaf, name, server.check, false)?;
                verifier.verify(peer).map_err(explained)
            }
            #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
            PlatformVerifier::System(machine) => {
                machine.verify(peer, &self.issuers, &self.policy, explained)
            }
        }
    }
}

fn issuer_unknown(refusal: &CertificateError) -> bool {
    refusal.alert() == AlertDescription::UnknownCa
        && match refusal.reason() {
            CertificateReason::UnknownIssuer => {
                matches!(refusal.position(), None | Some(crate::tls::ChainIndex(0)))
            }
            CertificateReason::Verifier { code: None } => refusal.position().is_none(),
            _ => false,
        }
}

type Check = Arc<dyn CertificateVerifier>;
#[derive(Clone)]
pub(crate) enum VerificationPlan {
    Builtin {
        roots: RootCertStore,
        names: NameCheck,
        extra: Option<Check>,
    },
    Platform {
        delegate: Check,
        names: NameCheck,
    },
    Unchecked {
        extra: Option<Check>,
    },
}
impl VerificationPlan {
    pub(crate) fn compile(
        auth: &ServerAuth,
        extra: Option<Check>,
        policy: &crate::signature_registry::SignaturePolicy,
        _issuers: &super::IssuerPolicy,
    ) -> Self {
        match auth {
            ServerAuth::Builtin { roots, names } => Self::Builtin {
                roots: roots.clone(),
                names: *names,
                extra,
            },
            ServerAuth::Dangerous => Self::Unchecked { extra },
            ServerAuth::Platform { verifier, names } => Self::Platform {
                names: *names,
                delegate: Arc::new(Platform {
                    verifier: verifier.clone(),
                    policy: policy.clone(),
                    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
                    issuers: _issuers.clone(),
                }),
            },
        }
    }
    pub(crate) fn verifier(&self) -> Option<&Check> {
        match self {
            Self::Builtin { extra, .. } | Self::Unchecked { extra } => extra.as_ref(),
            Self::Platform { delegate, .. } => Some(delegate),
        }
    }
    pub(crate) fn requires_name(&self) -> bool {
        !matches!(self, Self::Unchecked { .. })
    }
    pub(crate) fn roots(&self) -> Option<&RootCertStore> {
        match self {
            Self::Builtin { roots, .. } => Some(roots),
            Self::Platform { .. } | Self::Unchecked { .. } => None,
        }
    }
    pub(crate) fn names(&self) -> NameCheck {
        match self {
            Self::Builtin { names, .. } | Self::Platform { names, .. } => *names,
            Self::Unchecked { .. } => NameCheck::Required,
        }
    }
    pub(crate) fn established(&self) -> CertificateVerification {
        match self {
            Self::Builtin {
                names: NameCheck::Required,
                ..
            } => CertificateVerification::ChainAndName,
            Self::Builtin {
                names: NameCheck::Exempt,
                ..
            } => CertificateVerification::Chain,
            Self::Unchecked { .. } | Self::Platform { .. } => CertificateVerification::Unchecked,
        }
    }
    #[cfg(test)]
    pub(crate) fn extra_mut(&mut self) -> &mut Option<Check> {
        match self {
            Self::Builtin { extra, .. } | Self::Unchecked { extra } => extra,
            Self::Platform { .. } => panic!("a delegated verifier is mandatory"),
        }
    }
}

/// Fails for a store without an anchor, by which every peer would be of an unknown issuer.
/// Whether the store distrusts those that it has is not asked.
fn anchored(roots: RootCertStore) -> Result<RootCertStore, ConfigError> {
    if roots.is_empty() {
        return Err(ConfigError::NoTrust);
    }
    Ok(roots)
}

impl Trust {
    /// The verification of this crate, with these roots and pins, and with what the store
    /// distrusts.
    ///
    /// A store that holds no certificate is [`ConfigError::NoTrust`], whatever it distrusts.
    pub fn roots(roots: RootCertStore) -> Result<Self, ConfigError> {
        Ok(Self::of(ServerAuth::Builtin {
            roots: anchored(roots)?,
            names: NameCheck::Required,
        }))
    }

    /// The same for what a [`SystemTrust`](crate::SystemTrust) has loaded. It holds a root,
    /// or there would be none.
    #[cfg(all(feature = "system-trust", not(any(windows, target_os = "macos"))))]
    pub(crate) fn installed(roots: RootCertStore) -> Self {
        debug_assert!(!roots.is_empty());
        Self::of(ServerAuth::Builtin {
            roots,
            names: NameCheck::Required,
        })
    }

    /// Delegates server trust, time and revocation to a verifier of the caller's.
    /// TLS checks leaf syntax, usage, SAN and proof of possession, and holds the key of
    /// the leaf and its handshake signature to the policy.
    ///
    /// The algorithms and the revocation of the chain are the verifier's business, and
    /// nobody else knows the path that it accepted. So other settings that decide trust, a
    /// rule for issuers that refuses anything, and a policy that permits less on
    /// certificates than the public profile are [`ConfigError::PlatformVerifierConflict`]
    /// when the configuration is built.
    pub fn platform_verifier(verifier: Arc<dyn CertificateVerifier>) -> Self {
        Self::delegate(PlatformVerifier::Opaque(verifier))
    }

    pub(crate) fn delegate(verifier: PlatformVerifier) -> Self {
        Self::of(ServerAuth::Platform {
            verifier,
            names: NameCheck::Required,
        })
    }

    /// Disables authentication of the peer. Exposes traffic to active interception.
    /// None of the chain, its validity, revocation and the server's name is checked, so
    /// use this only with a pin that is checked in another way.
    ///
    /// The policy still decides about the key of the leaf and the handshake signature, and
    /// its rule for issuers is not applied. The private profile does not permit this:
    /// [`ConfigError::NotInProfile`].
    pub fn dangerously_accept_invalid_certificates() -> Self {
        Self::of(ServerAuth::Dangerous)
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
            ServerAuth::Builtin { names, .. } | ServerAuth::Platform { names, .. } => {
                *names = NameCheck::Exempt;
            }
            ServerAuth::Dangerous => {}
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
        let (source, checks_name) = match self.auth() {
            ServerAuth::Builtin { names, .. } => ("roots", *names == NameCheck::Required),
            ServerAuth::Platform { names, .. } => ("platform", *names == NameCheck::Required),
            ServerAuth::Dangerous => ("unchecked", false),
        };
        f.debug_struct("Trust")
            .field("source", &source)
            .field("checks_name", &checks_name)
            .finish()
    }
}

/// Client-authentication policy for a server (mTLS).
#[derive(Clone)]
pub struct ClientAuth {
    pub(crate) roots: RootCertStore,
    pub(crate) required: bool,
    pub(crate) certificate_message: CertificateMessageLimit,
}

impl ClientAuth {
    /// Whether a client without a certificate is refused.
    pub fn required(&self) -> bool {
        self.required
    }

    /// Changes the anchors while preserving the request mode and message limit.
    pub fn with_roots(mut self, roots: RootCertStore) -> Result<Self, ConfigError> {
        self.roots = anchored(roots)?;
        Ok(self)
    }

    /// Asks clients for a certificate that leads to one of `roots`.
    ///
    /// If `required`, a client without one is refused, with `certificate_required` in
    /// TLS 1.3 and `handshake_failure` in TLS 1.2. Otherwise it is served as an anonymous one.
    /// A certificate that is shown has to be good in either case, so a store that holds none
    /// is [`ConfigError::NoTrust`] in either case.
    pub fn new(roots: RootCertStore, required: bool) -> Result<Self, ConfigError> {
        Ok(Self {
            roots: anchored(roots)?,
            required,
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
    let root = Certificate::self_signed_general(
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
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Not one that distrusts something either, which is no reason to trust anybody.
    #[test]
    fn a_store_without_an_anchor_is_no_trust() {
        let mut distrusting = RootCertStore::new();
        distrusting.distrust_cert_sha256(crate::CertSha256([1; 32]));
        for empty in [RootCertStore::new(), distrusting] {
            let refused = Some(ConfigError::NoTrust);
            assert_eq!(Trust::roots(empty.clone()).err(), refused);
            for required in [true, false] {
                assert_eq!(ClientAuth::new(empty.clone(), required).err(), refused);
            }
        }
    }

    /// Two settings that the user of a program may both have chosen come to the same,
    /// whatever was said about names.
    #[test]
    fn the_exemption_of_names_never_changes_the_source() {
        let unchecked = Trust::dangerously_accept_invalid_certificates();
        let both = unchecked.dangerously_accept_invalid_hostnames();
        assert!(matches!(both.auth(), ServerAuth::Dangerous));
        // Not what a verifier beside it should pass over: it is the only check there is.
        assert_eq!(both.auth().name_check(), NameCheck::Required);

        let roots = Trust::in_a_stranger();
        let lax = roots.clone().dangerously_accept_invalid_hostnames();
        assert!(matches!(lax.auth(), ServerAuth::Builtin { .. }));
        assert_eq!(lax.auth().roots().map(RootCertStore::len), Some(1));
        assert_eq!(lax.auth().name_check(), NameCheck::Exempt);
        // Its copy was made before.
        assert_eq!(roots.auth().name_check(), NameCheck::Required);
    }
}
