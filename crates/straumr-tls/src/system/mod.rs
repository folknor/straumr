//! Trust from the platform verifier or an installed root bundle.
#[cfg(not(any(windows, target_os = "macos")))]
use crate::tls::RootCertStore;
#[cfg(any(windows, target_os = "macos", test))]
use crate::tls::trust::PlatformVerifier;
use crate::tls::{StoreError, Trust, pki::TrustAnchor};
use crate::x509::{Certificate, Validity};
#[cfg(any(windows, target_os = "macos", test))]
use alloc::sync::Arc;
use alloc::vec::Vec;
use std::io;

#[cfg(any(windows, test))]
mod decide;
#[cfg(any(windows, target_os = "macos", test))]
mod machine;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "macos", test))]
mod macos_decide;
#[cfg(any(windows, target_os = "macos", test))]
mod path;
#[cfg(any(windows, target_os = "macos", test))]
mod staples;
#[cfg(windows)]
mod windows;

#[cfg(any(windows, target_os = "macos", test))]
pub(crate) use machine::{Machine, Server};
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
    /// server. Up to 4096 entries and 16 MiB of DER are accepted, including duplicates.
    /// Each must name itself as its issuer. One that may not issue
    /// certificates only vouches for itself. Anything else is `InvalidInput`, and so is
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
    pub fn with_extra_roots(roots: impl IntoIterator<Item = Vec<u8>>) -> io::Result<Self> {
        #[cfg(windows)]
        {
            let machine = Machine::new(windows::Verifier, collect_extras(roots)?);
            Ok(Self(Backend::Platform(Arc::new(machine))))
        }
        #[cfg(target_os = "macos")]
        {
            let machine = Machine::new(macos::Verifier, collect_extras(roots)?);
            Ok(Self(Backend::Platform(Arc::new(machine))))
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        Self::built_in(roots, RootCertStore::add_native_roots_reporting)
    }

    /// The built-in verifier over what `installed` loads.
    #[cfg(not(any(windows, target_os = "macos")))]
    fn built_in(
        extras: impl IntoIterator<Item = Vec<u8>>,
        installed: impl FnOnce(&mut RootCertStore) -> crate::NativeRoots,
    ) -> io::Result<Self> {
        let mut roots = RootCertStore::new();
        for extra in collect_extras(extras)? {
            roots.add_anchor(extra.anchor);
        }
        let report = installed(&mut roots);
        report.outcome()?;
        let skipped = report.skipped;
        Ok(Self(Backend::BuiltIn { roots, skipped }))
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

    /// Installed root files and certificates that were left out because
    /// they could not be read or used. Empty when using a platform verifier.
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

/// A root the caller supplied.
pub(crate) struct Extra {
    #[cfg(any(windows, target_os = "macos", test))]
    der: Vec<u8>,
    /// Whether it may issue, and the limits it sets for what is below it.
    anchor: TrustAnchor,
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
    /// Too many entries, including duplicates.
    Count,
    /// The total input would exceed the root bundle allowance.
    Bytes,
}

impl ExtraRootError {
    fn input(index: usize, fault: ExtraRootFault) -> io::Error {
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
            ExtraRootFault::Count => write!(f, "too many extra roots at index {index}"),
            ExtraRootFault::Bytes => {
                write!(f, "extra roots exceed the byte limit at index {index}")
            }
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

impl core::error::Error for ExtraRootError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match &self.fault {
            ExtraRootFault::Refused(cause) => Some(cause),
            ExtraRootFault::NotSelfIssued | ExtraRootFault::Bytes | ExtraRootFault::Count => None,
        }
    }
}

/// Every extra root comes through here, whoever verifies with it. Subject and issuer have
/// to be the same name, which a `RootCertStore` does not ask of a pin.
fn parse_extra(der: &[u8], digest: [u8; 32]) -> Result<(TrustAnchor, Validity), ExtraRootFault> {
    let parsed = Certificate::decode_checked(der)
        .map_err(|error| ExtraRootFault::Refused(StoreError::Certificate(error)))?;
    if !parsed.fields.self_issued {
        return Err(ExtraRootFault::NotSelfIssued);
    }
    let validity = parsed.fields.validity.clone();
    let anchor = TrustAnchor::new(parsed, digest).map_err(ExtraRootFault::Refused)?;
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
    /// The verification time, which has to be between 1970 and the end of 9999.
    VerificationTime,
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
            Self::VerificationTime => "the verification time",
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
    #[cfg(any(windows, target_os = "macos", test))]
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
            PlatformOperation::VerificationTime => {
                f.write_str("the verification time is not between 1970 and the end of 9999")?;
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

impl core::error::Error for PlatformError where Self: Send + Sync + 'static {}

fn collect_extras(roots: impl IntoIterator<Item = Vec<u8>>) -> io::Result<Vec<Extra>> {
    use crate::x509::limits::{EXTRA_ROOTS, ROOT_BUNDLE_BYTES};
    let mut left = ROOT_BUNDLE_BYTES;
    let mut seen = alloc::collections::BTreeSet::new();
    let mut extras = Vec::new();
    for (index, der) in roots.into_iter().enumerate() {
        if index >= EXTRA_ROOTS {
            return Err(ExtraRootError::input(index, ExtraRootFault::Count));
        }
        left = left
            .checked_sub(der.len() as u64)
            .ok_or_else(|| ExtraRootError::input(index, ExtraRootFault::Bytes))?;
        let digest = straumr_crypto::hash::sha256(&der);
        if seen.insert(digest) {
            extras.push(
                Extra::from_input(der, digest)
                    .map_err(|error| ExtraRootError::input(index, error))?,
            );
        }
    }
    Ok(extras)
}

impl Extra {
    #[cfg(test)]
    fn parse(der: Vec<u8>) -> Result<Self, ExtraRootFault> {
        let digest = straumr_crypto::hash::sha256(&der);
        Self::from_input(der, digest)
    }

    fn from_input(der: Vec<u8>, digest: [u8; 32]) -> Result<Self, ExtraRootFault> {
        let (anchor, validity) = parse_extra(&der, digest)?;
        // Windows judges the validity of a pin by itself.
        #[cfg(not(any(target_os = "macos", test)))]
        let _ = validity;
        Ok(Self {
            #[cfg(any(target_os = "macos", test))]
            validity,
            #[cfg(any(windows, target_os = "macos", test))]
            der,
            anchor,
        })
    }
}

#[cfg(test)]
mod tests;
