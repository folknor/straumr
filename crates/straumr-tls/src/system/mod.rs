//! Trust from the platform verifier or an installed root bundle.
use crate::tls::{AlertDescription, ConfigBuilder, Error};
use crate::x509::Certificate;
use alloc::vec::Vec;
use std::io;

#[cfg(any(windows, test))]
mod decide;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

/// Server trust as this machine is set up, for one line on every platform:
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use straumr_tls::{SystemTrust, tls::Config};
/// let trust = SystemTrust::new()?;
/// let config = Config::builder().os_rng().server_name("example.com")
///     .system_trust(&trust).build()?;
/// # Ok(()) }
/// ```
///
/// On Windows every full handshake asks CryptoAPI, so enterprise roots, roots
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
/// On macOS each full handshake evaluates the server with Security.framework
/// and the current keychain trust settings. This can block, including while
/// fetching missing intermediates. Caller-supplied roots with existing trust
/// settings are evaluated under those settings. Explicit file sources use the built-in
/// verifier instead.
///
/// On other systems the installed roots are read once, honoring
/// `SSL_CERT_FILE` and `SSL_CERT_DIR`, and the built-in verifier checks the
/// chain.
///
/// With platform trust on Windows or macOS, other roots, CRLs,
/// raw keys, a fixed time or a changed signature policy in the same
/// configuration make `Connection::client` fail.
#[derive(Clone)]
pub struct SystemTrust {
    #[cfg(target_os = "macos")]
    macos_verifier: Option<alloc::sync::Arc<macos::Verifier>>,
    #[cfg(windows)]
    verifier: alloc::sync::Arc<windows::Verifier>,
    #[cfg(not(windows))]
    roots: crate::tls::RootCertStore,
    #[cfg(not(windows))]
    skipped: Vec<crate::Skipped>,
}

impl core::fmt::Debug for SystemTrust {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SystemTrust(..)")
    }
}

impl SystemTrust {
    /// Trust what the machine trusts. Fails if no root bundle is installed,
    /// when using the built-in verifier.
    pub fn new() -> io::Result<Self> {
        Self::with_extra_roots([])
    }

    /// Also trust these DER certificates, for a private CA or a self-signed
    /// server. Each must name itself as its issuer. One that may not issue
    /// certificates only vouches for itself. Anything else is `InvalidInput`.
    ///
    /// What the machine distrusts or knows to be revoked stays refused on
    /// Windows, below an extra root too. macOS applies the keychain settings.
    pub fn with_extra_roots(roots: impl IntoIterator<Item = Vec<u8>>) -> io::Result<Self> {
        Self::build(roots, None)
    }

    /// [`with_extra_roots`](Self::with_extra_roots), with the installed
    /// roots read from these sources instead of those `SSL_CERT_FILE` and
    /// `SSL_CERT_DIR` name: nothing reads the environment. `None` takes the
    /// platform's usual paths, an empty directory slice reads no directory,
    /// as in
    /// [`RootCertStore::add_native_roots_from`](crate::tls::RootCertStore::add_native_roots_from).
    /// On Windows there are no files to read and both are ignored.
    pub fn from_sources(
        file: Option<&std::path::Path>,
        dirs: Option<&[std::path::PathBuf]>,
        roots: impl IntoIterator<Item = Vec<u8>>,
    ) -> io::Result<Self> {
        Self::build(roots, Some((file, dirs)))
    }

    /// `sources` is `None` for the environment's choice.
    fn build(
        roots: impl IntoIterator<Item = Vec<u8>>,
        sources: Option<(Option<&std::path::Path>, Option<&[std::path::PathBuf]>)>,
    ) -> io::Result<Self> {
        let extras = roots
            .into_iter()
            .enumerate()
            .map(|(index, der)| {
                Extra::parse(der).map_err(|error| ExtraRootError::input(index, error))
            })
            .collect::<io::Result<Vec<_>>>()?;
        #[cfg(windows)]
        {
            let _ = sources;
            Ok(Self {
                verifier: alloc::sync::Arc::new(windows::Verifier::new(extras)),
            })
        }
        #[cfg(not(windows))]
        {
            #[cfg(target_os = "macos")]
            if sources.is_none() {
                return Ok(Self {
                    macos_verifier: Some(alloc::sync::Arc::new(macos::Verifier(extras))),
                    roots: crate::tls::RootCertStore::new(),
                    skipped: Vec::new(),
                });
            }
            let mut roots = crate::tls::RootCertStore::new();
            for (index, extra) in extras.into_iter().enumerate() {
                roots
                    .add_der(extra.der)
                    .map_err(|error| ExtraRootError::input(index, ExtraError::X509(error)))?;
            }
            let report = match sources {
                None => roots.add_native_roots_reporting(),
                Some((file, dirs)) => roots.add_native_roots_from(file, dirs),
            };
            let skipped = report.skipped.clone();
            report.into_result()?;
            Ok(Self {
                #[cfg(target_os = "macos")]
                macos_verifier: None,
                roots,
                skipped,
            })
        }
    }

    /// Whether feeding a connection during its handshake can block on disk or
    /// network. An async driver then has to do that on another thread.
    pub fn blocks(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            self.macos_verifier.is_some()
        }
        #[cfg(not(target_os = "macos"))]
        cfg!(windows)
    }

    /// Installed root files and certificates that were left out because
    /// they could not be read or used. Empty when using a platform verifier.
    pub fn skipped(&self) -> &[crate::Skipped] {
        #[cfg(windows)]
        {
            &[]
        }
        #[cfg(not(windows))]
        &self.skipped
    }
}

impl ConfigBuilder {
    /// Authenticate the server as this machine would. Replaces roots, verifier
    /// or exemption set before.
    pub fn system_trust(self, trust: &SystemTrust) -> Self {
        #[cfg(windows)]
        {
            let verifier = alloc::sync::Arc::clone(&trust.verifier);
            self.roots(crate::tls::RootCertStore::new())
                .platform_verifier(verifier)
        }
        #[cfg(target_os = "macos")]
        if let Some(verifier) = &trust.macos_verifier {
            let verifier = alloc::sync::Arc::clone(verifier);
            return self
                .roots(crate::tls::RootCertStore::new())
                .platform_verifier(verifier);
        }
        #[cfg(not(windows))]
        self.verify_certificates(true).roots(trust.roots.clone())
    }
}

#[cfg(feature = "ureq")]
impl crate::TlsConnector {
    /// Authenticate servers as this machine would. A ureq timeout cannot
    /// interrupt a native trust evaluation, see [`SystemTrust`].
    pub fn with_system_trust(trust: &SystemTrust) -> Self {
        #[cfg(windows)]
        {
            let verifier = alloc::sync::Arc::clone(&trust.verifier);
            Self::with_platform_verifier(verifier)
        }
        #[cfg(target_os = "macos")]
        if let Some(verifier) = &trust.macos_verifier {
            let verifier = alloc::sync::Arc::clone(verifier);
            return Self::with_platform_verifier(verifier);
        }
        #[cfg(not(windows))]
        Self::with_roots(trust.roots.clone())
    }
}

impl Error {
    /// Why the server's certificate was refused, as the TLS alert for it. An
    /// unknown issuer, an expired or a revoked certificate read the same whether
    /// the built-in verifier or Windows refused:
    /// `UnknownIssuer` and `CertificateRejected(UNKNOWN_CA)` both give
    /// `UNKNOWN_CA`. `None` if this is not about a certificate.
    pub fn certificate_rejection(&self) -> Option<AlertDescription> {
        if !self.is_certificate_error() {
            return None;
        }
        Some(
            self.certificate_alert()
                .unwrap_or(AlertDescription::BadCertificate),
        )
    }
}

/// A root the caller supplied.
struct Extra {
    der: Vec<u8>,
    /// May sign other certificates. The same rule as in `RootCertStore`.
    #[cfg(any(windows, target_os = "macos", test))]
    issues: bool,
}

#[derive(Debug)]
struct ExtraRootError {
    index: usize,
    error: ExtraError,
}

impl ExtraRootError {
    fn input(index: usize, error: ExtraError) -> io::Error {
        straumr_diagnostics::report!(straumr_diagnostics::Event::TlsExtraRootRejected { index });
        io::Error::new(io::ErrorKind::InvalidInput, Self { index, error })
    }
}

impl core::fmt::Display for ExtraRootError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "extra root at index {}: {}", self.index, self.error)
    }
}

impl core::error::Error for ExtraRootError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match &self.error {
            ExtraError::X509(error) => Some(error),
            ExtraError::IssuerMismatch => None,
        }
    }
}

#[derive(Debug)]
enum ExtraError {
    X509(crate::x509::Error),
    IssuerMismatch,
}

impl core::fmt::Display for ExtraError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::X509(error) => error.fmt(f),
            Self::IssuerMismatch => f.write_str("subject and issuer differ"),
        }
    }
}

impl Extra {
    fn parse(der: Vec<u8>) -> Result<Self, ExtraError> {
        let bad = ExtraError::X509;
        let cert = Certificate::parse_der(&der).map_err(bad)?;
        if cert.subject_der().map_err(bad)? != cert.issuer_der().map_err(bad)? {
            return Err(ExtraError::IssuerMismatch);
        }
        #[cfg(any(windows, test))]
        let issues = {
            use crate::tls::pki::{anchor_ca, anchor_may_issue};
            let ca = anchor_ca(&cert, cert.basic_constraints().map_err(bad)?).map_err(bad)?;
            anchor_may_issue(ca, cert.key_usage().map_err(bad)?)
        };
        #[cfg(all(target_os = "macos", not(test)))]
        let issues = {
            // Pre-v3 roots can lack basic constraints. A v3 certificate
            // without CA authorization is an exact leaf pin.
            let ca = match cert.basic_constraints().map_err(bad)? {
                Some((ca, _)) => ca,
                None => cert.version().map_err(bad)? < 3,
            };
            ca && cert
                .key_usage()
                .map_err(bad)?
                .is_none_or(|usage| usage & crate::x509::KeyUsageBits::KEY_CERT_SIGN.0 != 0)
        };
        Ok(Self {
            der,
            #[cfg(any(windows, target_os = "macos", test))]
            issues,
        })
    }
}

#[cfg(test)]
mod tests;
