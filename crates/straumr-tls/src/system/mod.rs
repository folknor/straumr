//! Trust from the platform verifier or an installed root bundle.
#[cfg(not(any(windows, target_os = "macos")))]
use crate::tls::RootCertStore;
use crate::tls::Trust;
#[cfg(any(windows, target_os = "macos", test))]
use crate::tls::trust::PlatformVerifier;
#[cfg(any(windows, target_os = "macos", test))]
use alloc::sync::Arc;
use alloc::vec::Vec;
use std::io;

mod extra;
mod failure;
#[cfg(any(windows, target_os = "macos", test))]
use extra::Extra;
use extra::collect_extras;
pub use extra::{ExtraRootError, ExtraRootFault};
pub use failure::{PlatformAnswer, PlatformCall, PlatformError, PlatformInput};
#[cfg(any(windows, target_os = "macos", test))]
mod machine;
#[cfg(any(target_os = "macos", test))]
mod macos {
    #[cfg(target_os = "macos")]
    pub(super) mod binding;
    pub(super) mod decision;
}
#[cfg(any(windows, target_os = "macos", test))]
mod path;
#[cfg(any(windows, target_os = "macos", test))]
mod staples;
#[cfg(any(windows, test))]
mod windows {
    #[cfg(windows)]
    pub(super) mod binding;
    pub(super) mod decision;
}

#[cfg(any(windows, target_os = "macos", test))]
pub(crate) use machine::Machine;
#[cfg(any(windows, target_os = "macos", test))]
use path::judge;

/// Server trust as this machine is set up, for one line on every platform:
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use straumr_tls::{SystemTrust, tls::{ClientConfig, ClientPolicy, Trust}};
/// let trust = Trust::system(&SystemTrust::new()?);
/// let config = ClientConfig::builder(ClientPolicy::public(), trust)
///     .server_name("example.com").build()?;
/// # Ok(()) }
/// ```
///
/// On Windows every handshake asks CryptoAPI, so enterprise roots, roots
/// Windows downloads on demand and the Disallowed store of the machine apply. The stores are those of the account the
/// process runs as, which include the machine's and the enterprise's. A
/// certificate below the root that is known to be revoked is refused. If
/// nobody can be asked, for instance because outgoing connections are blocked,
/// revocation stays unknown and does not fail the handshake. Windows is told to
/// apply an accumulated timeout when fetching revocation data. Validity is
/// checked at the time the configuration's clock reads, the same as the
/// built-in verifier, not at Windows' own clock. Fetching a missing intermediate or root runs
/// under the limits Windows itself has. The call blocks the thread that feeds
/// the connection and no timeout interrupts it, see [`blocks`](Self::blocks).
///
/// On macOS each handshake evaluates the server with Security.framework
/// and the current keychain trust settings. This can block, including while
/// fetching missing intermediates. Caller-supplied roots with existing trust
/// settings are evaluated under those settings.
///
/// On other systems the installed roots are read once, honoring
/// `SSL_CERT_FILE` and `SSL_CERT_DIR`, and the built-in verifier checks the
/// chain. A program with raised privileges must not take these from whoever starts it.
/// There it names its files itself, with
/// [`RootCertStore::add_native_roots_from`](crate::tls::RootCertStore::add_native_roots_from),
/// and hands the store to
/// [`Trust::roots`]. That reads the files named on every system and never
/// asks Windows or macOS.
///
/// To reach a server whose certificate is for another name, follow
/// [`Trust::system`] with
/// [`dangerously_accept_invalid_hostnames`](Trust::dangerously_accept_invalid_hostnames).
/// Everything above still counts, including what the machine trusts or
/// distrusts for that name in particular. On macOS this relies on the layout
/// of the list of faults Security.framework gives, which Apple does not
/// document; a list that looks different is a refusal.
///
/// With platform trust on Windows or macOS, other settings about trust in the same
/// configuration, such as CRLs or a fixed time, make
/// [`ClientConfigBuilder::build`](crate::tls::ClientConfigBuilder::build) fail with
/// [`PlatformVerifierConflict`](crate::tls::ConfigError::PlatformVerifierConflict). So does
/// a policy that permits less on certificates than the public profile, such as the private
/// one: what the system knows of revocation and of its own trust lists cannot be held to
/// it.
/// The rule for [`issuers`](crate::tls::ClientPolicy::issuers) is applied everywhere. On
/// Windows and macOS that is after the system has accepted, on the path it chose,
/// and a refusal is final even if another path would have done. The keys of that
/// path and the algorithms of its signatures are held to the public profile in the
/// same way: one with SHA-1, or with an RSA key below 2048 bits, is refused although
/// the system takes it.
#[derive(Clone)]
pub struct SystemTrust(Backend);

#[derive(Clone)]
enum Backend {
    #[cfg(any(windows, target_os = "macos", test))]
    Platform(Arc<Machine>),
    #[cfg(not(any(windows, target_os = "macos")))]
    BuiltIn {
        /// With at least one anchor, or loading them has failed.
        roots: RootCertStore,
        skipped: Vec<crate::Skipped>,
        skipped_count: usize,
    },
}

impl core::fmt::Debug for SystemTrust {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SystemTrust(..)")
    }
}

impl SystemTrust {
    /// Trust what the machine trusts. Fails if no root bundle is installed,
    /// when using the built-in verifier.
    pub fn new() -> Result<Self, crate::RootsError> {
        Self::from_extras(Vec::new())
    }

    /// Also trust these DER certificates, for a private CA or a self-signed
    /// server. Up to 4096 entries and 16 MiB of DER are accepted, including duplicates.
    /// Each must name itself as its issuer. One that may not issue
    /// certificates only vouches for itself. Anything else gives [SystemTrustError::Extra], as does
    /// what a [`RootCertStore`](crate::tls::RootCertStore) would not take, such as a root with a critical extension that
    /// is unknown here. That holds on every platform, also where the system knows more.
    ///
    /// A server that is accepted because of an extra root has passed the built-in verifier
    /// too, by the same rules as below a root in a `RootCertStore`. The limits that the root
    /// sets itself are among them. On Windows and macOS it checks the path that the system
    /// chose, and a refusal is final, even if another path would have done.
    ///
    /// What the machine distrusts or knows to be revoked stays refused on
    /// Windows, below an extra root too. macOS applies the keychain settings.
    pub fn with_extra_roots(
        roots: impl IntoIterator<Item = Vec<u8>>,
    ) -> Result<Self, SystemTrustError> {
        Ok(Self::from_extras(collect_extras(roots)?)?)
    }

    fn from_extras(extras: Vec<extra::Extra>) -> Result<Self, crate::RootsError> {
        #[cfg(windows)]
        {
            let machine = Machine::new(windows::binding::Verifier, extras);
            Ok(Self(Backend::Platform(Arc::new(machine))))
        }
        #[cfg(target_os = "macos")]
        {
            let machine = Machine::new(macos::binding::Verifier, extras);
            Ok(Self(Backend::Platform(Arc::new(machine))))
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        Self::built_in(extras, RootCertStore::add_native_roots_reporting)
    }

    /// The built-in verifier over what `installed` loads.
    #[cfg(not(any(windows, target_os = "macos")))]
    fn built_in(
        extras: Vec<extra::Extra>,
        installed: impl FnOnce(&mut RootCertStore) -> crate::NativeRoots,
    ) -> Result<Self, crate::RootsError> {
        let mut roots = RootCertStore::new();
        for extra in extras {
            roots.add_anchor(extra.anchor);
        }
        let report = installed(&mut roots);
        report.outcome()?;
        Ok(Self(Backend::BuiltIn {
            roots,
            skipped_count: report.skipped_count(),
            skipped: report.into_skipped(),
        }))
    }

    /// Whether feeding a connection during its handshake can block on disk or
    /// network. An async driver then has to do that on another thread.
    pub fn blocks(&self) -> bool {
        match &self.0 {
            #[cfg(any(windows, target_os = "macos", test))]
            Backend::Platform(machine) => machine.blocks(),
            #[cfg(not(any(windows, target_os = "macos")))]
            Backend::BuiltIn { .. } => false,
        }
    }

    /// Total failures reading or using installed root sources and certificates,
    /// including failures beyond the sample. Zero with a platform verifier.
    pub fn skipped_count(&self) -> usize {
        match &self.0 {
            #[cfg(any(windows, target_os = "macos", test))]
            Backend::Platform(_) => 0,
            #[cfg(not(any(windows, target_os = "macos")))]
            Backend::BuiltIn { skipped_count, .. } => *skipped_count,
        }
    }

    /// The first 64 failures in encounter order. See [`Self::skipped_count`]
    /// for the total. Empty when using a platform verifier.
    pub fn skipped(&self) -> &[crate::Skipped] {
        match &self.0 {
            #[cfg(any(windows, target_os = "macos", test))]
            Backend::Platform(_) => &[],
            #[cfg(not(any(windows, target_os = "macos")))]
            Backend::BuiltIn { skipped, .. } => skipped,
        }
    }
}

impl Trust {
    /// Authenticate the server as this machine would.
    pub fn system(trust: &SystemTrust) -> Self {
        match &trust.0 {
            #[cfg(any(windows, target_os = "macos", test))]
            Backend::Platform(machine) => {
                Self::delegate(PlatformVerifier::System(Arc::clone(machine)))
            }
            #[cfg(not(any(windows, target_os = "macos")))]
            Backend::BuiltIn { roots, .. } => Self::installed(roots.clone()),
        }
    }
}

#[cfg(test)]
mod tests;

/// A refusal of an extra certificate or failure to load installed roots.
#[derive(Debug, Clone)]
pub enum SystemTrustError {
    Extra(ExtraRootError),
    Roots(crate::RootsError),
}
impl From<ExtraRootError> for SystemTrustError {
    fn from(error: ExtraRootError) -> Self {
        Self::Extra(error)
    }
}
impl From<crate::RootsError> for SystemTrustError {
    fn from(error: crate::RootsError) -> Self {
        Self::Roots(error)
    }
}
impl From<SystemTrustError> for io::Error {
    fn from(error: SystemTrustError) -> Self {
        match error {
            SystemTrustError::Extra(e) => Self::new(io::ErrorKind::InvalidInput, e),
            SystemTrustError::Roots(e) => e.into(),
        }
    }
}
impl core::fmt::Display for SystemTrustError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Extra(e) => e.fmt(f),
            Self::Roots(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for SystemTrustError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(match self {
            Self::Extra(e) => e,
            Self::Roots(e) => e,
        })
    }
}
