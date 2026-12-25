//! Trust from the platform verifier or an installed root bundle.
use crate::tls::{
    ClientConfigBuilder, RootCertStore, StoreError,
    config::{PathVerifier, PlatformVerifier},
    pki::TrustAnchor,
};
use crate::x509::{Certificate, Validity};
use alloc::{sync::Arc, vec::Vec};
use std::io;

#[cfg(any(windows, test))]
mod decide;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "macos", test))]
mod macos_decide;
mod path;
mod staples;
#[cfg(windows)]
mod windows;

pub(crate) use path::judge;

/// Server trust as this machine is set up, for one line on every platform:
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use straumr_tls::{SystemTrust, tls::{ClientConfig, ClientPolicy}};
/// let trust = SystemTrust::new()?;
/// let config = ClientConfig::builder(ClientPolicy::public()).server_name("example.com")
///     .system_trust(&trust).build()?;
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
/// settings are evaluated under those settings. Explicit file sources use the built-in
/// verifier instead.
///
/// On other systems the installed roots are read once, honoring
/// `SSL_CERT_FILE` and `SSL_CERT_DIR`, and the built-in verifier checks the
/// chain. A program with raised privileges, which must not take these from
/// whoever starts it, uses [`from_sources`](Self::from_sources).
///
/// To reach a server whose certificate is for another name, follow
/// `system_trust` with
/// [`dangerously_accept_invalid_hostnames`](crate::tls::ClientConfigBuilder::dangerously_accept_invalid_hostnames).
/// Everything above still counts, including what the machine trusts or
/// distrusts for that name in particular. On macOS this relies on the layout
/// of the list of faults Security.framework gives, which Apple does not
/// document; a list that looks different is a refusal.
///
/// With platform trust on Windows or macOS, other trust settings in the same
/// configuration, such as roots, CRLs or a fixed time, make [`ClientConfigBuilder::build`]
/// fail with
/// [`PlatformVerifierConflict`](crate::tls::ConfigError::PlatformVerifierConflict). So does
/// a policy that permits less on certificates than the public profile, such as the private
/// one: what the system knows of revocation and of its own trust lists cannot be held to
/// it.
/// The rule for [`issuers`](ClientConfigBuilder::issuers) is applied everywhere. On
/// Windows and macOS that is after the system has accepted, on the path it chose,
/// and a refusal is final even if another path would have done. The keys of that
/// path and the algorithms of its signatures are held to the public profile in the
/// same way: one with SHA-1, or with an RSA key below 2048 bits, is refused although
/// the system takes it.
#[derive(Clone)]
pub struct SystemTrust(Backend);

#[derive(Clone)]
enum Backend {
    #[cfg_attr(
        not(any(windows, target_os = "macos", test)),
        expect(
            dead_code,
            reason = "Only native verifier targets construct this backend"
        )
    )]
    Platform(Arc<dyn PathVerifier>),
    #[cfg_attr(windows, expect(dead_code, reason = "Windows always uses CryptoAPI"))]
    BuiltIn {
        roots: RootCertStore,
        skipped: Vec<crate::Skipped>,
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
    pub fn new() -> io::Result<Self> {
        Self::with_extra_roots([])
    }

    /// Also trust these DER certificates, for a private CA or a self-signed
    /// server. Each must name itself as its issuer. One that may not issue
    /// certificates only vouches for itself. Anything else is `InvalidInput`, and so is
    /// what a [`RootCertStore`] would not take, such as a root with a critical extension that
    /// is unknown here. That holds on every platform, also where the system knows more.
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
        #[cfg(windows)]
        {
            let _ = sources;
            Ok(Self(Backend::Platform(Arc::new(windows::Verifier::new(
                platform_extras(roots)?,
            )))))
        }
        #[cfg(not(windows))]
        {
            #[cfg(target_os = "macos")]
            if sources.is_none() {
                return Ok(Self(Backend::Platform(Arc::new(macos::Verifier(
                    platform_extras(roots)?,
                )))));
            }
            let extras = roots;
            let mut roots = RootCertStore::new();
            for (index, der) in extras.into_iter().enumerate() {
                let (anchor, _) =
                    parse_extra(&der).map_err(|error| ExtraRootError::input(index, error))?;
                roots.add_anchor(anchor);
            }
            let report = match sources {
                None => roots.add_native_roots_reporting(),
                Some((file, dirs)) => roots.add_native_roots_from(file, dirs),
            };
            let skipped = report.skipped.clone();
            report.into_result()?;
            Ok(Self(Backend::BuiltIn { roots, skipped }))
        }
    }

    /// Whether feeding a connection during its handshake can block on disk or
    /// network. An async driver then has to do that on another thread.
    pub fn blocks(&self) -> bool {
        matches!(&self.0, Backend::Platform(_))
    }

    /// Installed root files and certificates that were left out because
    /// they could not be read or used. Empty when using a platform verifier.
    pub fn skipped(&self) -> &[crate::Skipped] {
        match &self.0 {
            Backend::Platform(_) => &[],
            Backend::BuiltIn { skipped, .. } => skipped,
        }
    }
}

impl ClientConfigBuilder {
    /// Authenticate the server as this machine would. Replaces roots, verifier
    /// or exemption set before.
    pub fn system_trust(self, trust: &SystemTrust) -> Self {
        match &trust.0 {
            Backend::Platform(verifier) => self
                .roots(RootCertStore::new())
                .delegate(PlatformVerifier::System(Arc::clone(verifier))),
            Backend::BuiltIn { roots, .. } => self.verify_certificates(true).roots(roots.clone()),
        }
    }
}

/// A root the caller supplied.
#[cfg(any(windows, target_os = "macos", test))]
struct Extra {
    der: Vec<u8>,
    /// May sign other certificates, as its [`TrustAnchor`] says.
    issues: bool,
    #[cfg(any(target_os = "macos", test))]
    validity: Validity,
}

/// A root handed to [`SystemTrust`] that it does not take. It is the payload of
/// the `InvalidInput` that the constructors return.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtraRootError {
    index: usize,
    fault: ExtraRootFault,
}

/// What is wrong with an extra root.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtraRootFault {
    /// It is not a certificate that can be a trust anchor.
    Refused(StoreError),
    /// Its subject and issuer differ, so it is not a root.
    NotSelfIssued,
}

impl ExtraRootError {
    fn input(index: usize, fault: ExtraRootFault) -> io::Error {
        straumr_diagnostics::report!(straumr_diagnostics::Event::TlsExtraRootRejected { index });
        io::Error::new(io::ErrorKind::InvalidInput, Self { index, fault })
    }

    /// Which of the roots it is, counting from 0.
    pub fn index(&self) -> usize {
        self.index
    }

    /// What is wrong with it.
    pub fn fault(&self) -> &ExtraRootFault {
        &self.fault
    }
}

impl core::fmt::Display for ExtraRootError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let index = self.index;
        match self.fault {
            ExtraRootFault::Refused(_) => write!(f, "the extra root at index {index} is unusable"),
            ExtraRootFault::NotSelfIssued => {
                write!(
                    f,
                    "the extra root at index {index} has another issuer than itself"
                )
            }
        }
    }
}

impl core::error::Error for ExtraRootError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match &self.fault {
            ExtraRootFault::Refused(cause) => Some(cause),
            ExtraRootFault::NotSelfIssued => None,
        }
    }
}

/// Every extra root comes through here, whoever verifies with it. Subject and issuer have
/// to be the same name, which a `RootCertStore` does not ask of a pin.
fn parse_extra(der: &[u8]) -> Result<(TrustAnchor, Validity), ExtraRootFault> {
    let parsed = Certificate::decode_checked(der)
        .map_err(|error| ExtraRootFault::Refused(StoreError::Certificate(error)))?;
    if !parsed.fields.self_issued {
        return Err(ExtraRootFault::NotSelfIssued);
    }
    let validity = parsed.fields.validity.clone();
    let anchor = TrustAnchor::new(parsed).map_err(ExtraRootFault::Refused)?;
    Ok((anchor, validity))
}

/// A platform call or local processing step in certificate verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformOperation {
    /// CFArrayCreate.
    CFArrayCreate,
    /// CFDataCreate.
    CFDataCreate,
    /// CFDateCreate.
    CFDateCreate,
    /// CFStringCreateWithBytes.
    CFStringCreateWithBytes,
    /// CertAddEncodedCertificateToStore.
    CertAddEncodedCertificateToStore,
    /// CertAddEncodedCertificateToStore for an extra root.
    CertAddEncodedCertificateToStoreExtraRoot,
    /// CertGetCertificateChain.
    CertGetCertificateChain,
    /// CertOpenStore.
    CertOpenStore,
    /// CertSetCertificateContextProperty.
    CertSetCertificateContextProperty,
    /// CertVerifyCertificateChainPolicy.
    CertVerifyCertificateChainPolicy,
    /// The verification time as a CFDate.
    DateRange,
    /// The verification time as a FILETIME.
    FileTime,
    /// A length as a DWORD.
    Length,
    /// Reading the CERT_CHAIN_CONTEXT.
    ReadChain,
    /// Reading the path the system chose.
    ReadPath,
    /// SecCertificateCopyData.
    SecCertificateCopyData,
    /// SecCertificateCreateWithData for an extra root.
    SecCertificateCreateWithDataExtraRoot,
    /// SecPolicyCreateSSL.
    SecPolicyCreateSSL,
    /// SecTrustCreateWithCertificates.
    SecTrustCreateWithCertificates,
    /// SecTrustEvaluateWithError.
    SecTrustEvaluateWithError,
    /// SecTrustGetCertificateAtIndex.
    SecTrustGetCertificateAtIndex,
    /// SecTrustGetCertificateCount.
    SecTrustGetCertificateCount,
    /// SecTrustSetAnchorCertificates.
    SecTrustSetAnchorCertificates,
    /// SecTrustSetAnchorCertificatesOnly.
    SecTrustSetAnchorCertificatesOnly,
    /// SecTrustSetOCSPResponse.
    SecTrustSetOCSPResponse,
    /// SecTrustSetVerifyDate.
    SecTrustSetVerifyDate,
    /// The server name as a wide string.
    ServerName,
}

impl core::fmt::Display for PlatformOperation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::CFArrayCreate => "CFArrayCreate",
            Self::CFDataCreate => "CFDataCreate",
            Self::CFDateCreate => "CFDateCreate",
            Self::CFStringCreateWithBytes => "CFStringCreateWithBytes",
            Self::CertAddEncodedCertificateToStore => "CertAddEncodedCertificateToStore",
            Self::CertAddEncodedCertificateToStoreExtraRoot => {
                "CertAddEncodedCertificateToStore for an extra root"
            }
            Self::CertGetCertificateChain => "CertGetCertificateChain",
            Self::CertOpenStore => "CertOpenStore",
            Self::CertSetCertificateContextProperty => "CertSetCertificateContextProperty",
            Self::CertVerifyCertificateChainPolicy => "CertVerifyCertificateChainPolicy",
            Self::DateRange => "the verification time as a CFDate",
            Self::FileTime => "the verification time as a FILETIME",
            Self::Length => "a length as a DWORD",
            Self::ReadChain => "reading the CERT_CHAIN_CONTEXT",
            Self::ReadPath => "reading the path the system chose",
            Self::SecCertificateCopyData => "SecCertificateCopyData",
            Self::SecCertificateCreateWithDataExtraRoot => {
                "SecCertificateCreateWithData for an extra root"
            }
            Self::SecPolicyCreateSSL => "SecPolicyCreateSSL",
            Self::SecTrustCreateWithCertificates => "SecTrustCreateWithCertificates",
            Self::SecTrustEvaluateWithError => "SecTrustEvaluateWithError",
            Self::SecTrustGetCertificateAtIndex => "SecTrustGetCertificateAtIndex",
            Self::SecTrustGetCertificateCount => "SecTrustGetCertificateCount",
            Self::SecTrustSetAnchorCertificates => "SecTrustSetAnchorCertificates",
            Self::SecTrustSetAnchorCertificatesOnly => "SecTrustSetAnchorCertificatesOnly",
            Self::SecTrustSetOCSPResponse => "SecTrustSetOCSPResponse",
            Self::SecTrustSetVerifyDate => "SecTrustSetVerifyDate",
            Self::ServerName => "the server name as a wide string",
        })
    }
}

/// The machine's own certificate verification could not be asked: a call to
/// Windows or macOS failed, or could not be made. It is the cause of a
/// [`VerifierUnavailable`](crate::tls::VerifierUnavailable) and says nothing
/// about the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlatformError {
    operation: PlatformOperation,
    code: Option<i64>,
}

impl PlatformError {
    fn failed(operation: PlatformOperation, code: Option<i64>) -> crate::tls::VerifierError {
        crate::tls::VerifierError::unavailable(Self { operation, code })
    }

    /// The system function that failed, or what could not be handed to it.
    pub fn operation(&self) -> PlatformOperation {
        self.operation
    }

    /// The system's own code: an `OSStatus` of macOS, a `GetLastError` of
    /// Windows. `None` where it gives none.
    pub fn code(&self) -> Option<i64> {
        self.code
    }
}

impl core::fmt::Display for PlatformError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.operation {
            PlatformOperation::FileTime | PlatformOperation::DateRange => {
                f.write_str("the verification time is outside the system's range")?;
            }
            PlatformOperation::ServerName => {
                f.write_str("the server name cannot be handed to the system")?;
            }
            PlatformOperation::Length => {
                f.write_str("the input is too long for the system")?;
            }
            op => write!(f, "could not verify the certificate chain at {op}")?,
        }
        self.code.map_or(Ok(()), |code| write!(f, " (code {code})"))
    }
}

impl core::error::Error for PlatformError {}

#[cfg(any(windows, target_os = "macos"))]
fn platform_extras(roots: impl IntoIterator<Item = Vec<u8>>) -> io::Result<Vec<Extra>> {
    roots
        .into_iter()
        .enumerate()
        .map(|(index, der)| Extra::parse(der).map_err(|error| ExtraRootError::input(index, error)))
        .collect()
}

#[cfg(any(windows, target_os = "macos", test))]
impl Extra {
    fn parse(der: Vec<u8>) -> Result<Self, ExtraRootFault> {
        let (anchor, validity) = parse_extra(&der)?;
        // Windows judges the validity of a pin by itself.
        #[cfg(not(any(target_os = "macos", test)))]
        let _ = validity;
        Ok(Self {
            #[cfg(any(target_os = "macos", test))]
            validity,
            der,
            issues: anchor.issues(),
        })
    }
}

#[cfg(test)]
mod tests;
