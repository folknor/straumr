//! Whom a client takes for the server it asked for, and whom a server takes for a client.
//!
//! Each is one value that is chosen whole, so that no result depends on the order in which
//! its parts were set, and none of them can be empty because somebody forgot the roots.

use alloc::sync::Arc;

use super::CertificateVerifier;
use super::config::ConfigError;
use super::pki::RootCertStore;
#[cfg(feature = "system-trust")]
use alloc::vec::Vec;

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
    #[cfg(feature = "system-trust")]
    System(Arc<dyn PathVerifier>),
}

impl PlatformVerifier {
    /// Whether the rules for the issuers of a path can be applied to its verdict.
    pub(super) fn tells_the_path(&self) -> bool {
        match self {
            Self::Opaque(_) => false,
            #[cfg(feature = "system-trust")]
            Self::System(_) => true,
        }
    }
}

/// The path on which a platform accepted a server, and by whose trust. It goes from the
/// server's certificate up to a trust anchor, each followed by its issuer.
#[cfg(feature = "system-trust")]
#[cfg_attr(
    not(any(windows, target_os = "macos", test)),
    expect(
        dead_code,
        reason = "Only native verifier targets have a platform that accepts a path"
    )
)]
pub(crate) enum AcceptedPath<'a> {
    /// The machine trusts the anchor, by its own rules and with whatever these make of the
    /// limits in it. More chains follow the first if the anchor is trusted because of
    /// another one, see `CERT_CHAIN_CONTEXT` of Windows.
    Machine(Vec<Vec<Vec<u8>>>),
    /// The platform took the caller's word for the anchor. So that is not the machine's
    /// trust, and the path has to hold by the rules of this crate too.
    Supplied {
        /// With the certificate of `anchor` as the last one.
        path: Vec<Vec<u8>>,
        anchor: &'a super::pki::TrustAnchor,
    },
}

/// A verifier that tells what its acceptance rests on.
#[cfg(feature = "system-trust")]
pub(crate) trait PathVerifier: Send + Sync {
    /// The path of a server that is accepted.
    fn accepted_path(
        &self,
        peer: &super::PeerCertificates<'_>,
    ) -> Result<AcceptedPath<'_>, super::VerifierError>;

    /// Whether the caller supplied this very certificate as a root. Only then may a
    /// server show one that says CA: it is trusted as itself.
    fn supplied(&self, _cert: &[u8]) -> bool {
        false
    }
}

impl ServerAuth {
    pub(crate) fn name_check(&self) -> NameCheck {
        match self {
            Self::Builtin { names, .. } | Self::Platform { names, .. } => *names,
            // Nothing is checked, but nobody asked for the exemption either.
            Self::Dangerous => NameCheck::Required,
        }
    }
    pub(crate) fn requires_name(&self) -> bool {
        !matches!(self, Self::Dangerous)
    }
    pub(crate) fn chain_status(&self) -> ChainStatus {
        match self {
            Self::Builtin { .. } => ChainStatus::Verified,
            Self::Dangerous | Self::Platform { .. } => ChainStatus::Unchecked,
        }
    }
    /// What the built-in verification trusts, where there is any.
    pub(crate) fn roots(&self) -> Option<&RootCertStore> {
        match self {
            Self::Builtin { roots, .. } => Some(roots),
            Self::Dangerous | Self::Platform { .. } => None,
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
}

impl ClientAuth {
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
        })
    }
}

/// A root that no peer in any test leads to.
#[cfg(test)]
pub(crate) fn a_strangers_root() -> RootCertStore {
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2044, 1, 1, 0, 0, 0),
    );
    let key = crate::test_util::p384_key(b"a stranger's root");
    let (signer, name) = (
        CertSigner::Ecdsa(&key),
        DistinguishedName::common_name("a stranger"),
    );
    let root = Certificate::self_signed_general(&signer, &name, &validity, 1, true, &[]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(root.to_der().to_vec()).unwrap();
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
        assert_eq!(lax.auth().chain_status(), ChainStatus::Verified);
        assert_eq!(lax.auth().roots().map(RootCertStore::len), Some(1));
        assert_eq!(lax.auth().name_check(), NameCheck::Exempt);
        // Its copy was made before.
        assert_eq!(roots.auth().name_check(), NameCheck::Required);
    }
}
