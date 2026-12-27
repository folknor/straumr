/// A text that is no fingerprint: one has exactly 64 hexadecimal digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct InvalidFingerprint;

impl core::fmt::Display for InvalidFingerprint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a SHA-256 fingerprint is 64 hexadecimal digits")
    }
}

impl core::error::Error for InvalidFingerprint {}

macro_rules! fingerprint {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; 32]);

        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                for byte in self.0 {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
        }

        impl core::str::FromStr for $name {
            type Err = InvalidFingerprint;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                let mut bytes = [0; 32];
                let digits: &[u8; 64] =
                    text.as_bytes().try_into().map_err(|_| InvalidFingerprint)?;
                let digit = |c: u8| {
                    let value = char::from(c).to_digit(16).ok_or(InvalidFingerprint)?;
                    u8::try_from(value).map_err(|_| InvalidFingerprint)
                };
                for (byte, [high, low]) in bytes.iter_mut().zip(digits.as_chunks::<2>().0) {
                    *byte = digit(*high)? << 4 | digit(*low)?;
                }
                Ok(Self(bytes))
            }
        }
    };
}

fingerprint!(
    CertSha256,
    "SHA-256 of a DER certificate, written as 64 hex digits."
);
fingerprint!(
    SpkiSha256,
    "SHA-256 of DER SubjectPublicKeyInfo, written as 64 hex digits."
);

#[cfg(test)]
#[test]
fn fingerprint_hex() {
    use alloc::string::ToString;
    let hex = "aB".repeat(32);
    assert_eq!(hex.parse::<CertSha256>(), Ok(CertSha256([0xab; 32])));
    assert_eq!(SpkiSha256([0xab; 32]).to_string(), hex.to_lowercase());
    assert!(hex[..62].parse::<CertSha256>().is_err());
    assert_eq!(
        "gg".repeat(32).parse::<SpkiSha256>(),
        Err(InvalidFingerprint)
    );
}

use crate::tls::{RootCertStore, StoreError};
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
use straumr_base::Shown;
use straumr_crypto::der::{self, PemError, PemLabel, pem_blocks};

/// The names that Mozilla trusts a root for, where that is not all of them. NSS has this in
/// its code, and neither the certificate nor a file of roots says it. So it goes by the
/// SHA-256 fingerprint, for each bundle that a root comes from. The tests compare
/// this with what `webpki-roots` publishes.
#[cfg(any(
    feature = "webpki-roots",
    feature = "native-roots",
    feature = "system-trust"
))]
fn imposed_names(fingerprint: &[u8; 32]) -> Option<crate::x509::NameConstraints> {
    use crate::x509::{NameConstraints, NameSubtrees};
    /// TUBITAK Kamu SM SSL Kok Sertifikasi - Surum 1, of the Turkish government.
    const TUBITAK: [u8; 32] = [
        0x46, 0xed, 0xc3, 0x68, 0x90, 0x46, 0xd5, 0x3a, 0x45, 0x3f, 0xb3, 0x10, 0x4a, 0xb8, 0x0d,
        0xca, 0xec, 0x65, 0x8b, 0x26, 0x60, 0xea, 0x16, 0x29, 0xdd, 0x7e, 0x86, 0x79, 0x90, 0x64,
        0x87, 0x16,
    ];
    (*fingerprint == TUBITAK).then(|| NameConstraints {
        permitted: NameSubtrees {
            dns: alloc::vec![".tr".into()],
            ..NameSubtrees::default()
        },
        ..NameConstraints::default()
    })
}

impl RootCertStore {
    /// Adds every certificate in a PEM text, as [`add_pem`](Self::add_pem) adds one: the CAs of
    /// an organisation, say. Blocks of other kinds, such as keys and CRLs, are passed over.
    ///
    /// A certificate that cannot be read or cannot be an anchor costs none of the others and is listed
    /// in the report. If none was added, the error has the list, and the store
    /// is unchanged.
    ///
    /// Each root is trusted as its certificate says, like any that you add yourself. Mozilla trusts
    /// a few only for some names, and a store that has such a root with that limit has it
    /// without afterwards, though [`loaded`](PemRoots::loaded) does not count it.
    /// `add_native_roots_from`, with `native-roots` or `system-trust`, reads a file of public roots
    /// and keeps the limits.
    pub fn add_all_pem(&mut self, pem: &str) -> Result<PemRoots, PemRootsError> {
        let before = self.len();
        let (mut accepted, mut skipped) = (0, alloc::vec::Vec::new());
        // What there is instead, if there is no certificate.
        let mut other = None;
        let mut index = 0;
        for block in pem_blocks(pem) {
            if !block.is_certificate() {
                other = other.or_else(|| block.decode_as(PemLabel::Certificate).err());
                continue;
            }
            let added = block
                .decode_as(PemLabel::Certificate)
                .map_err(|cause| StoreError::Certificate(der::Error::from(cause).into()))
                .and_then(|der| self.add_der(der));
            match added {
                Ok(()) => accepted += 1,
                Err(reason) => skipped.push(SkippedPem { index, reason }),
            }
            index += 1;
        }
        if index == 0 {
            return Err(PemRootsError::NoCertificate(
                other.unwrap_or(PemError::NoBlock),
            ));
        }
        if accepted == 0 {
            return Err(PemRootsError::Refused(skipped));
        }
        Ok(PemRoots {
            accepted,
            loaded: self.len() - before,
            skipped,
        })
    }

    /// The bundled Mozilla server roots alone.
    ///
    /// The bundle comes from `webpki-root-certs`, whose version is up to your lock
    /// file. A root that Mozilla trusts only for some names is trusted for those alone.
    /// A root in it that this crate cannot use is left out.
    /// [`add_webpki_roots`](Self::add_webpki_roots) says which and why. The first call
    /// here also reports how many as an event of `straumr-diagnostics`, if the
    /// application has turned that on.
    #[cfg(feature = "webpki-roots")]
    pub fn mozilla() -> Self {
        static MOZILLA: std::sync::OnceLock<RootCertStore> = std::sync::OnceLock::new();
        let mut skipped = 0;
        let store = MOZILLA
            .get_or_init(|| {
                let mut roots = Self::new();
                skipped = roots.add_webpki_roots().skipped.len();
                roots
            })
            .clone();
        // Not in there: a logger of the application may want these roots itself.
        if skipped != 0 {
            straumr_diagnostics::report!(straumr_diagnostics::Event::TlsBundledRootsSkipped {
                count: skipped
            });
        }
        store
    }

    /// The installed root bundle, without the compiled-in roots. Fails where
    /// there is none, which on Windows is always so unless the environment
    /// names one, see
    /// [`add_native_roots_reporting`](Self::add_native_roots_reporting).
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    pub fn native() -> std::io::Result<Self> {
        let mut roots = Self::new();
        roots.add_native_roots()?;
        Ok(roots)
    }

    /// Union of enabled sources. Feature unification may add sources.
    /// Use a source-specific constructor for a fixed trust policy.
    ///
    /// With `native-roots` it is an error, whatever else is enabled, if the
    /// installed bundle and certificate directories give no usable root or a
    /// named one cannot be read. Only Unix systems have known places for them:
    /// elsewhere, as on Windows, the feature adds nothing unless
    /// `SSL_CERT_FILE` or `SSL_CERT_DIR` names a source. A union without any
    /// root is an error too.
    ///
    /// What Windows or macOS itself trusts or distrusts does not count, for
    /// the compiled-in roots either. `SystemTrust`, with the `system-trust`
    /// feature, asks the system.
    #[cfg_attr(not(feature = "native-roots"), allow(unused_mut))]
    pub fn configured() -> Result<Self, RootsError> {
        #[cfg(feature = "webpki-roots")]
        let mut roots = Self::mozilla();
        #[cfg(not(feature = "webpki-roots"))]
        let mut roots = Self::new();
        #[cfg(feature = "native-roots")]
        native::add_if_expected(&mut roots, &native::Sources::from_env())?;
        if roots.is_empty() {
            return Err(RootsError::NoSource);
        }
        Ok(roots)
    }

    /// Adds the bundled Mozilla server roots, and says which of them this crate
    /// cannot use and left out.
    #[cfg(feature = "webpki-roots")]
    pub fn add_webpki_roots(&mut self) -> WebpkiRoots {
        self.add_bundle(
            webpki_root_certs::TLS_SERVER_ROOT_CERTS
                .iter()
                .map(AsRef::as_ref),
        )
    }

    #[cfg(feature = "webpki-roots")]
    fn add_bundle(&mut self, bundle: impl Iterator<Item = &'static [u8]>) -> WebpkiRoots {
        let before = self.len();
        let mut skipped = alloc::vec::Vec::new();
        for der in bundle {
            if let Err(reason) = self.add_imported(der, imposed_names) {
                skipped.push(SkippedRoot { der, reason });
            }
        }
        WebpkiRoots {
            loaded: self.len() - before,
            skipped,
        }
    }

    /// Load the installed roots, see
    /// [`add_native_roots_reporting`](Self::add_native_roots_reporting), and return how
    /// many were added. Returns zero if every usable root was already present.
    /// The error holds a [`RootsError`]: its kind is that of the failure to read
    /// a source that was named, `NotFound` if there is no source, and otherwise,
    /// if none gave a usable root, that of the first failure to read one or
    /// `InvalidData`.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    pub fn add_native_roots(&mut self) -> std::io::Result<usize> {
        self.add_native_roots_reporting().into_result()
    }

    /// Load installed roots from files and hash directories on Linux,
    /// the BSDs and macOS:
    ///
    /// 1. the file named by `SSL_CERT_FILE`, or else the first bundle file
    ///    of the known locations that can be read;
    /// 2. the hashed certificate directories named by `SSL_CERT_DIR`
    ///    (separated as in `PATH`: by `:`, on Windows by `;`), or else the
    ///    known ones. Only files named like `c_rehash` names them
    ///    (`5ad8a5d6.0`) count, so the bundle that usually sits in the same
    ///    directory is not read twice.
    ///
    /// Bundles must be regular files of at most 16 MiB and hashed files
    /// regular files of at most 1 MiB.
    /// A certificate found twice is added once. A file that cannot be read
    /// and each occurrence of a certificate that does not parse or is refused
    /// as an anchor are skipped and listed in the report. A missing PEM footer
    /// does not hide the next block, as
    /// [`pem_blocks`](straumr_crypto::der::pem_blocks) has it. An unreadable bundle named by
    /// `SSL_CERT_FILE` or directory named by `SSL_CERT_DIR` aborts the load. An
    /// empty entry of `SSL_CERT_DIR` names no directory. How many were skipped is
    /// also an event of `straumr-diagnostics`, once for each load.
    ///
    /// A root that Mozilla trusts only for some names is limited to those here too,
    /// though the files do not say so.
    ///
    /// Unlike OpenSSL, this heeds the two variables in a program with raised
    /// privileges (setuid) as well, where whoever starts it says with them whom
    /// it trusts. Such a program names its sources itself, with
    /// [`add_native_roots_from`](Self::add_native_roots_from).
    ///
    /// On macOS this reads the bundle file the system ships, not the trust
    /// settings of the keychains: roots an administrator added to or removed
    /// from the keychain are not seen.
    ///
    /// Windows, like any system but Unix, has no known locations, so only what
    /// the variables name is read. Its certificate store is left alone: a list of the roots in it
    /// would lack those Windows fetches on demand, and would lose what else it
    /// knows about them, such as which certificates below them it distrusts.
    /// `SystemTrust` asks Windows itself.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    pub fn add_native_roots_reporting(&mut self) -> NativeRoots {
        native::load(self, &native::Sources::from_env())
    }

    /// Load roots with caller-supplied source overrides, without reading the
    /// environment. An omitted override selects the platform's usual paths.
    /// An empty directory slice disables hashed-directory loading.
    ///
    /// Whatever the file, it counts as a bundle: a root that Mozilla trusts only for some
    /// names is limited to those, as in
    /// [`add_native_roots_reporting`](Self::add_native_roots_reporting).
    /// [`add_der`](Self::add_der) trusts it without.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    pub fn add_native_roots_from(
        &mut self,
        file: Option<&std::path::Path>,
        dirs: Option<&[std::path::PathBuf]>,
    ) -> NativeRoots {
        native::load(self, &native::Sources::with_overrides(file, dirs))
    }
}

/// What [`RootCertStore::add_all_pem`] did.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PemRoots {
    /// How many certificates were taken, those included that are in the text twice or were in
    /// the store before. Never zero. That one is taken does not mean that it may issue
    /// others, or that it is not distrusted.
    pub accepted: usize,
    /// How many roots the store has gained.
    pub loaded: usize,
    /// The certificates that were left out, in their order.
    pub skipped: alloc::vec::Vec<SkippedPem>,
}

/// A certificate in a PEM text that [`RootCertStore::add_all_pem`] left out.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SkippedPem {
    /// Its position among the certificates of the text, counting from 0.
    pub index: usize,
    /// What [`RootCertStore::add_pem`] would say of it.
    pub reason: StoreError,
}

impl core::fmt::Display for SkippedPem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "#{}: {}", self.index, self.reason)
    }
}

/// Why [`RootCertStore::add_all_pem`] added nothing.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum PemRootsError {
    /// There is no certificate in the text. The cause says what there is instead.
    NoCertificate(PemError),
    /// None of them can be a trust anchor. The source is the first reason.
    Refused(alloc::vec::Vec<SkippedPem>),
}

impl core::fmt::Display for PemRootsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NoCertificate(_) => "the text has no certificate",
            Self::Refused(_) => "no certificate in the text can be a trust anchor",
        })
    }
}

impl core::error::Error for PemRootsError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::NoCertificate(cause) => Some(cause),
            Self::Refused(skipped) => Some(&skipped.first()?.reason),
        }
    }
}

/// What [`RootCertStore::add_webpki_roots`] did.
#[cfg(feature = "webpki-roots")]
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct WebpkiRoots {
    /// Roots newly added to the store.
    pub loaded: usize,
    /// Roots of the bundle that were left out. One that was in the store already
    /// is not among them.
    pub skipped: alloc::vec::Vec<SkippedRoot>,
}

/// A root of the bundle that this crate cannot use. It prints as the SHA-256
/// fingerprint of the certificate, by which it can be looked up, and the reason.
#[cfg(feature = "webpki-roots")]
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SkippedRoot {
    /// The certificate as it is in the bundle.
    pub der: &'static [u8],
    pub reason: crate::tls::StoreError,
}

#[cfg(feature = "webpki-roots")]
impl core::fmt::Display for SkippedRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{}: {}",
            CertSha256(straumr_crypto::hash::sha256(self.der)),
            self.reason
        )
    }
}

/// What [`RootCertStore::add_native_roots_reporting`] did.
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct NativeRoots {
    /// Roots newly added to the store.
    pub loaded: usize,
    /// A source yielded a usable certificate, possibly one already in the store.
    usable: bool,
    /// Files and directories that were read, whether or not they held roots.
    pub sources: alloc::vec::Vec<std::path::PathBuf>,
    /// What was left out, and why.
    pub skipped: alloc::vec::Vec<Skipped>,
    /// A source that was named explicitly and cannot be read. Nothing was added
    /// then.
    pub source_error: Option<RootsError>,
}

/// A file or a certificate in it that [`NativeRoots`] left out.
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Skipped {
    pub path: std::path::PathBuf,
    /// The position of the certificate in the file, counting from 0, or
    /// `None` when the whole file was left out.
    pub index: Option<usize>,
    pub reason: SkipReason,
}

/// Why something was left out of [`NativeRoots`]. Quotes nothing from the file.
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
#[derive(Clone)]
#[non_exhaustive]
pub enum SkipReason {
    /// It cannot be read.
    Io(alloc::sync::Arc<std::io::Error>),
    /// The source is not a regular file.
    NotAFile,
    /// An explicitly named directory has no OpenSSL hash names.
    NoHashedFiles,
    /// The file exceeds the limit for its source.
    TooLarge,
    /// It is neither PEM nor DER.
    UnknownFormat,
    /// It holds no certificate.
    NoCertificate,
    /// The PEM block is damaged, or
    /// [`OtherLabel`](straumr_crypto::der::PemError::OtherLabel): it is another kind of
    /// certificate, such as OpenSSL's `TRUSTED CERTIFICATE`, whose trust settings this crate
    /// cannot honour.
    Pem(PemError),
    /// The certificate cannot be a trust anchor.
    Refused(crate::tls::StoreError),
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
impl core::fmt::Debug for SkipReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let cause: &dyn core::fmt::Debug = match self {
            Self::Io(cause) => &Shown::new(&**cause, crate::known),
            Self::Pem(cause) => cause,
            Self::Refused(cause) => cause,
            _ => return f.write_str(self.name()),
        };
        f.debug_tuple(self.name()).field(cause).finish()
    }
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
impl SkipReason {
    fn name(&self) -> &'static str {
        match self {
            Self::Io(_) => "Io",
            Self::NotAFile => "NotAFile",
            Self::NoHashedFiles => "NoHashedFiles",
            Self::TooLarge => "TooLarge",
            Self::UnknownFormat => "UnknownFormat",
            Self::NoCertificate => "NoCertificate",
            Self::Pem(_) => "Pem",
            Self::Refused(_) => "Refused",
        }
    }
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
impl core::fmt::Display for SkipReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Io(_) => "it cannot be read",
            Self::NotAFile => "expected a regular root file",
            Self::NoHashedFiles => "no hashed root files in directory (run c_rehash)",
            Self::TooLarge => "root file is too large",
            Self::UnknownFormat => "neither PEM nor DER",
            Self::NoCertificate => "no certificate in file",
            Self::Pem(_) => "the PEM block cannot be used",
            Self::Refused(_) => "it cannot be a trust anchor",
        })
    }
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
impl core::error::Error for SkipReason {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Io(cause) => Some(&**cause),
            Self::Pem(cause) => Some(cause),
            Self::Refused(cause) => Some(cause),
            _ => None,
        }
    }
}

/// Which setting named a source of roots.
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RootSetting {
    /// The environment variable `SSL_CERT_FILE`.
    EnvFile,
    /// The environment variable `SSL_CERT_DIR`.
    EnvDirs,
    /// The file handed to
    /// [`add_native_roots_from`](RootCertStore::add_native_roots_from).
    File,
    /// The directories handed to it.
    Dirs,
}

/// Why no roots were loaded. From [`RootCertStore::configured`], and the payload of the
/// `io::Error` that `RootCertStore::add_native_roots` and `SystemTrust` return.
///
/// For a source that was named and cannot be read it says which setting named it,
/// and in no case what a setting is or where anything lies.
/// `RootCertStore::add_native_roots_reporting` gives the paths too.
#[derive(Clone)]
#[non_exhaustive]
pub enum RootsError {
    /// This build has no source of roots that applies here: none is compiled in, or only
    /// that of the installed ones, on a system without a known place for them and with
    /// nothing in the environment that names one.
    NoSource,
    /// A source that was named explicitly cannot be read.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    Unreadable {
        /// What named it.
        setting: RootSetting,
        /// The system's error, or `InvalidData` around the [`SkipReason`] for a
        /// file that is not regular or too large.
        source: alloc::sync::Arc<std::io::Error>,
    },
    /// There is neither a bundle nor a directory of roots.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    NotInstalled,
    /// No usable root. Reports the first read failure, or the first other
    /// reason for skipping an entry if all reads succeeded.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    Unusable(Option<SkipReason>),
}

impl RootsError {
    /// Of the failure to read a source, `NotFound` without a source, and `InvalidData` for
    /// one that has no usable root.
    pub fn kind(&self) -> std::io::ErrorKind {
        match self {
            Self::NoSource => std::io::ErrorKind::NotFound,
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unreadable { source, .. } => source.kind(),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::NotInstalled => std::io::ErrorKind::NotFound,
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unusable(Some(SkipReason::Io(cause))) => cause.kind(),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unusable(_) => std::io::ErrorKind::InvalidData,
        }
    }
}

/// With its [`kind`](RootsError::kind), and the error itself as the payload.
impl From<RootsError> for std::io::Error {
    fn from(error: RootsError) -> Self {
        Self::new(error.kind(), error)
    }
}

impl core::fmt::Debug for RootsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoSource => f.write_str("NoSource"),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unreadable { setting, source } => f
                .debug_struct("Unreadable")
                .field("setting", setting)
                .field("source", &Shown::new(&**source, crate::known))
                .finish(),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::NotInstalled => f.write_str("NotInstalled"),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unusable(reason) => f.debug_tuple("Unusable").field(reason).finish(),
        }
    }
}

impl core::fmt::Display for RootsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NoSource => "this build has no source of root certificates for this platform",
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unreadable { setting, .. } => match setting {
                RootSetting::EnvFile => {
                    return write!(
                        f,
                        "the root certificates {} names cannot be read",
                        native::ENV_FILE
                    );
                }
                RootSetting::EnvDirs => {
                    return write!(f, "a directory {} names cannot be read", native::ENV_DIR);
                }
                RootSetting::File => "the given file of root certificates cannot be read",
                RootSetting::Dirs => "a given directory of root certificates cannot be read",
            },
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::NotInstalled if !native::HAS_KNOWN_LOCATIONS => {
                "no known root file locations on this platform"
            }
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::NotInstalled => "no root certificate bundle or directory installed",
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unusable(_) => "no usable root certificate",
        })
    }
}

impl core::error::Error for RootsError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::NoSource => None,
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unreadable { source, .. } => Some(&**source),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unusable(Some(reason)) => Some(reason),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::NotInstalled | Self::Unusable(None) => None,
        }
    }
}

/// With the path: this is the report the caller asked for, not an error.
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
impl core::fmt::Display for Skipped {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.index {
            Some(i) => write!(f, "{} #{i}: {}", self.path.display(), self.reason),
            None => write!(f, "{}: {}", self.path.display(), self.reason),
        }
    }
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
impl NativeRoots {
    pub(crate) fn into_result(self) -> std::io::Result<usize> {
        self.outcome().map_err(std::io::Error::from)
    }

    fn outcome(self) -> Result<usize, RootsError> {
        let error = if let Some(error) = self.source_error {
            error
        } else if self.usable {
            return Ok(self.loaded);
        } else if self.sources.is_empty() && self.skipped.is_empty() {
            RootsError::NotInstalled
        } else {
            let reason = self
                .skipped
                .into_iter()
                .map(|s| s.reason)
                .min_by_key(|reason| !matches!(reason, SkipReason::Io(_)));
            RootsError::Unusable(reason)
        };
        Err(error)
    }
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
mod native {
    use super::{NativeRoots, RootCertStore, RootSetting, RootsError, SkipReason, Skipped};
    use alloc::{borrow::Cow, sync::Arc, vec::Vec};
    use std::{
        collections::HashMap,
        ffi::{OsStr, OsString},
        io::ErrorKind,
        path::{Path, PathBuf},
    };
    use straumr_crypto::der::{PemBlock, PemLabel, pem_blocks};

    pub(super) const HAS_KNOWN_LOCATIONS: bool = cfg!(unix);
    pub(super) const ENV_FILE: &str = "SSL_CERT_FILE";
    pub(super) const ENV_DIR: &str = "SSL_CERT_DIR";

    /// The known locations, which are those of Unix. Windows must not look
    /// there: `/etc/ssl` is then a directory of the current drive, and where
    /// nobody has made it, any user may and could put a root of their own in it.
    const FILES: &[&str] = if HAS_KNOWN_LOCATIONS { UNIX_FILES } else { &[] };
    const DIRS: &[&str] = if HAS_KNOWN_LOCATIONS { UNIX_DIRS } else { &[] };

    /// Bundle files, the first readable one wins. Most come from Go's
    /// `crypto/x509` and `openssl-probe`.
    const UNIX_FILES: &[&str] = &[
        // Debian, Ubuntu, Gentoo, Arch (a link), Void
        "/etc/ssl/certs/ca-certificates.crt",
        // Fedora, RHEL 6
        "/etc/pki/tls/certs/ca-bundle.crt",
        // openSUSE
        "/etc/ssl/ca-bundle.pem",
        // OpenELEC
        "/etc/pki/tls/cacert.pem",
        // CentOS, RHEL 7 and later
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        // Arch
        "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
        // Alpine, OpenBSD, macOS
        "/etc/ssl/cert.pem",
        // FreeBSD
        "/usr/local/etc/ssl/cert.pem",
        // DragonFly
        "/usr/local/share/certs/ca-root-nss.crt",
        // NetBSD
        "/etc/openssl/certs/ca-certificates.crt",
    ];

    /// Hashed directories, all of them are read.
    const UNIX_DIRS: &[&str] = &[
        "/etc/ssl/certs",
        "/etc/pki/tls/certs",
        "/usr/local/share/certs",
        "/etc/openssl/certs",
    ];

    pub(super) struct Sources {
        pub files: Vec<PathBuf>,
        /// Read only the first that can be read.
        pub first_file_only: bool,
        pub dirs: Vec<PathBuf>,
        pub explicit_dirs: bool,
        /// Named by the environment and not by the caller.
        pub env: bool,
    }

    /// The directories in a value of `SSL_CERT_DIR`. An empty entry, as before a
    /// variable that was not set, names none.
    fn listed_dirs(value: &OsStr) -> Vec<PathBuf> {
        std::env::split_paths(value)
            .filter(|dir| !dir.as_os_str().is_empty())
            .collect()
    }

    impl Sources {
        pub fn from_env() -> Self {
            Self::resolve(|name| std::env::var_os(name))
        }

        fn resolve(lookup: impl Fn(&str) -> Option<OsString>) -> Self {
            let var = |name| lookup(name).filter(|v| !v.is_empty());
            let file = var(ENV_FILE).map(PathBuf::from);
            let dirs = var(ENV_DIR).map(|dirs| listed_dirs(&dirs));
            Self {
                env: true,
                ..Self::with_overrides(file.as_deref(), dirs.as_deref())
            }
        }

        pub(super) fn with_overrides(file: Option<&Path>, dirs: Option<&[PathBuf]>) -> Self {
            Self {
                files: file.map_or_else(
                    || FILES.iter().map(PathBuf::from).collect(),
                    |file| alloc::vec![file.to_path_buf()],
                ),
                first_file_only: file.is_none(),
                dirs: dirs.map_or_else(|| DIRS.iter().map(PathBuf::from).collect(), <[_]>::to_vec),
                explicit_dirs: dirs.is_some(),
                env: false,
            }
        }
    }

    /// [`load`], where a system without any place to look has nothing to add
    /// and nothing missing. That is decided by the sources, not by what was
    /// read: places that turn out empty are a broken installation.
    #[cfg(any(feature = "native-roots", test))]
    pub(super) fn add_if_expected(
        store: &mut RootCertStore,
        sources: &Sources,
    ) -> Result<(), RootsError> {
        if sources.files.is_empty() && sources.dirs.is_empty() {
            return Ok(());
        }
        load(store, sources).outcome().map(|_| ())
    }

    pub(super) fn load(store: &mut RootCertStore, sources: &Sources) -> NativeRoots {
        let mut out = NativeRoots::default();
        let mut staged = store.clone();
        let mut seen = HashMap::new();
        let skip = |out: &mut NativeRoots, path: &Path, reason: SkipReason| {
            out.skipped.push(Skipped {
                path: path.to_path_buf(),
                index: None,
                reason,
            });
        };
        let fail = |mut out: NativeRoots, setting, path: &Path, reason: SkipReason| {
            let source = match &reason {
                SkipReason::Io(e) => Arc::clone(e),
                other => Arc::new(std::io::Error::new(ErrorKind::InvalidData, other.clone())),
            };
            skip(&mut out, path, reason);
            out.source_error = Some(RootsError::Unreadable { setting, source });
            out.loaded = 0;
            out
        };
        let (file_setting, dirs_setting) = if sources.env {
            (RootSetting::EnvFile, RootSetting::EnvDirs)
        } else {
            (RootSetting::File, RootSetting::Dirs)
        };
        for path in &sources.files {
            match read_root_file(path, MAX_BUNDLE_BYTES) {
                Ok(bytes) => {
                    out.sources.push(path.clone());
                    add_file(&mut staged, &mut seen, &mut out, path, &bytes);
                    if sources.first_file_only {
                        break;
                    }
                }
                Err(reason) if !sources.first_file_only => {
                    return fail(out, file_setting, path, reason);
                }
                Err(SkipReason::Io(e)) if e.kind() == ErrorKind::NotFound => {}
                Err(reason) => skip(&mut out, path, reason),
            }
        }
        for dir in &sources.dirs {
            // A listing that breaks off is no listing. The number of entries has
            // no cap: whoever can fill a directory of roots can add a root to it,
            // which is worse, and dropping some of many would hide roots.
            let listed: std::io::Result<Vec<PathBuf>> = std::fs::read_dir(dir)
                .and_then(|entries| entries.map(|entry| Ok(entry?.path())).collect());
            let mut names = match listed {
                Ok(names) => names,
                Err(e) if sources.explicit_dirs => {
                    return fail(out, dirs_setting, dir, SkipReason::Io(Arc::new(e)));
                }
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => {
                    skip(&mut out, dir, SkipReason::Io(Arc::new(e)));
                    continue;
                }
            };
            out.sources.push(dir.clone());
            names.retain(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(hashed));
            if sources.explicit_dirs && names.is_empty() {
                skip(&mut out, dir, SkipReason::NoHashedFiles);
            }
            names.sort();
            for path in names {
                match read_root_file(&path, MAX_HASHED_FILE_BYTES) {
                    Ok(bytes) => add_file(&mut staged, &mut seen, &mut out, &path, &bytes),
                    Err(reason) => skip(&mut out, &path, reason),
                }
            }
        }
        *store = staged;
        // A source that was named and cannot be read is the caller's error, and has
        // returned above.
        if !out.skipped.is_empty() {
            straumr_diagnostics::report!(straumr_diagnostics::Event::TlsInstalledRootsSkipped {
                count: out.skipped.len()
            });
        }
        out
    }

    const MAX_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_HASHED_FILE_BYTES: u64 = 1024 * 1024;

    /// Bound reads even if a file grows after the metadata check.
    fn read_root_file(path: &Path, limit: u64) -> Result<Vec<u8>, SkipReason> {
        use std::io::Read;
        let io = |e| SkipReason::Io(Arc::new(e));
        // Opening a named pipe would block, so look first. The path can change
        // before it is opened, so look at the handle again. A pipe put there in
        // between still blocks. That is left as it is: whoever can do it can put a
        // root of their own there as well.
        if !std::fs::metadata(path).map_err(io)?.is_file() {
            return Err(SkipReason::NotAFile);
        }
        let file = std::fs::File::open(path).map_err(io)?;
        let metadata = file.metadata().map_err(io)?;
        if !metadata.is_file() {
            return Err(SkipReason::NotAFile);
        }
        if metadata.len() > limit {
            return Err(SkipReason::TooLarge);
        }
        let mut bytes = Vec::new();
        file.take(limit + 1).read_to_end(&mut bytes).map_err(io)?;
        if bytes.len() as u64 > limit {
            return Err(SkipReason::TooLarge);
        }
        Ok(bytes)
    }

    /// `c_rehash` names: eight hex digits, a dot, a decimal counter. An `r`
    /// before the dot names a CRL, which is no root.
    fn hashed(name: &str) -> bool {
        let Some((hash, n)) = name.split_once('.') else {
            return false;
        };
        hash.len() == 8
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
            && !n.is_empty()
            && n.bytes().all(|b| b.is_ascii_digit())
    }

    /// Whether to take a file for one DER certificate and never look for PEM in it.
    ///
    /// The tag of a SEQUENCE is also the digit 0, with which the text before a PEM block can
    /// begin. But no certificate goes without the tags of an INTEGER, an OBJECT IDENTIFIER and
    /// a BIT STRING, which are control characters, and text has none but blanks and line
    /// ends. So a DER file stays one if it is damaged or refused: PEM that is somewhere within
    /// it must not become a root. A text that begins with a 0 and has a stray control
    /// character is refused as a whole for that.
    fn is_der(bytes: &[u8]) -> bool {
        let binary = |b: &u8| b.is_ascii_control() && !b.is_ascii_whitespace();
        bytes.first() == Some(&0x30) && bytes.iter().any(binary)
    }

    /// Every PEM certificate in a file, or the file as one DER certificate.
    fn add_file(
        store: &mut RootCertStore,
        seen: &mut HashMap<[u8; 32], Result<(), crate::tls::StoreError>>,
        out: &mut NativeRoots,
        path: &Path,
        bytes: &[u8],
    ) {
        let mut skip = |index, reason| {
            out.skipped.push(Skipped {
                path: path.to_path_buf(),
                index,
                reason,
            });
        };
        // Parse a certificate once, but report a refusal at every occurrence.
        let mut add = |der: Vec<u8>| {
            seen.entry(straumr_crypto::hash::sha256(&der))
                .or_insert_with(|| {
                    let before = store.len();
                    store.add_imported(&der, super::imposed_names)?;
                    out.usable = true;
                    out.loaded += store.len() - before;
                    Ok(())
                })
                .clone()
        };
        // OpenSSL takes a DER file in a hashed directory too.
        if is_der(bytes) {
            if let Err(e) = add(bytes.to_vec()) {
                skip(None, SkipReason::Refused(e));
            }
            return;
        }
        // The text between the certificates can be in any encoding. A character that
        // is replaced here inside a block makes that block malformed.
        let decoded = alloc::string::String::from_utf8_lossy(bytes);
        let mut index = 0;
        // A CRL or a key in a bundle is no business of ours.
        for block in pem_blocks(&decoded).filter(PemBlock::is_certificate) {
            // OpenSSL's TRUSTED CERTIFICATE carries trust settings this
            // store cannot honour, so it is refused.
            let result = block
                .decode_as(PemLabel::Certificate)
                .map_err(SkipReason::Pem)
                .and_then(|der| add(der).map_err(SkipReason::Refused));
            if let Err(reason) = result {
                skip(Some(index), reason);
            }
            index += 1;
        }
        if index == 0 {
            // Nothing is replaced in what is text to begin with.
            let reason = match decoded {
                Cow::Borrowed(_) => SkipReason::NoCertificate,
                Cow::Owned(_) => SkipReason::UnknownFormat,
            };
            skip(None, reason);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use alloc::string::ToString;
        use straumr_crypto::der::PemError;

        /// A fresh self-signed certificate, a new key every call.
        fn pem() -> alloc::string::String {
            use crate::x509::{Certificate, Time, Validity};
            let valid = Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2044, 1, 1, 0, 0, 0),
            );
            let (cert, _) = Certificate::loopback_server(&valid, &[]).unwrap();
            straumr_crypto::der::pem_encode("CERTIFICATE", cert.to_der())
        }

        #[test]
        fn explicitly_named_directory_needs_hash_names() {
            let scratch = straumr_test_support::Scratch::new("unhashed");
            let dir = scratch.path();
            let bundle = dir.join("corp-ca.pem");
            std::fs::write(&bundle, pem()).unwrap();
            let mut store = RootCertStore::new();
            let report = store.add_native_roots_from(Some(&bundle), Some(&[dir.to_path_buf()]));
            assert_eq!(report.loaded, 1);
            assert_eq!(report.skipped.len(), 1);
            assert_eq!(report.skipped[0].path, dir);
            assert_eq!(report.skipped[0].index, None);
            assert!(matches!(
                report.skipped[0].reason,
                SkipReason::NoHashedFiles
            ));
        }

        #[test]
        fn hashed_names() {
            assert!(hashed("5ad8a5d6.0"));
            assert!(hashed("5AD8A5D6.12"));
            assert!(!hashed("5ad8a5d6.r0"));
            assert!(!hashed("ca-certificates.crt"));
            assert!(!hashed("5ad8a5d.0"));
        }

        /// Bad entries are skipped and reported, good ones still load, a
        /// root seen in the bundle and in the directory counts once, and the
        /// bundle in the hashed directory is not read.
        #[test]
        fn skips_and_reports() {
            let dir = straumr_test_support::Scratch::new("skips");
            let dir = dir.path();
            let good = pem();
            let other = pem();
            let bundle = dir.join("bundle.pem");
            let broken = good.replace("MI", "!!");
            std::fs::write(
                &bundle,
                alloc::format!(
                    "{good}{broken}-----BEGIN X509 CRL-----\nAA==\n-----END X509 CRL-----\n{other}"
                ),
            )
            .unwrap();
            let hashed_dir = dir.join("certs");
            std::fs::create_dir_all(&hashed_dir).unwrap();
            std::fs::write(hashed_dir.join("00000000.0"), &good).unwrap();
            std::fs::write(hashed_dir.join("00000001.0"), "garbage").unwrap();
            std::fs::write(hashed_dir.join("ca-certificates.crt"), "garbage").unwrap();
            let sources = Sources {
                files: alloc::vec![dir.join("missing.pem"), bundle.clone()],
                first_file_only: true,
                explicit_dirs: false,
                env: false,
                dirs: alloc::vec![hashed_dir.clone(), dir.join("nowhere")],
            };
            let mut store = RootCertStore::new();
            let report = load(&mut store, &sources);
            assert_eq!(report.loaded, 2, "{report:?}");
            assert_eq!(store.len(), 2);
            assert_eq!(report.sources, [bundle.clone(), hashed_dir.clone()]);
            let skipped: Vec<_> = report
                .skipped
                .iter()
                .map(|s| (s.path.clone(), s.index))
                .collect();
            assert_eq!(
                skipped,
                [(bundle, Some(1)), (hashed_dir.join("00000001.0"), None)],
                "{report:?}"
            );
        }

        /// Installed bundles come from Mozilla too, and have lost what it imposes.
        #[cfg(feature = "webpki-roots")]
        #[test]
        fn an_installed_root_has_the_constraint_of_mozilla() {
            let scratch = straumr_test_support::Scratch::new("imposed");
            let bundle = scratch.path().join("bundle.pem");
            let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter();
            let pem: alloc::string::String = roots
                .map(|der| straumr_crypto::der::pem_encode("CERTIFICATE", der))
                .collect();
            std::fs::write(&bundle, pem).unwrap();
            let mut store = RootCertStore::new();
            store
                .add_native_roots_from(Some(&bundle), Some(&[]))
                .into_result()
                .unwrap();
            let bundled = RootCertStore::mozilla();
            let mut limited = 0;
            for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
                let cert = crate::x509::Certificate::decode_checked(der).unwrap();
                let subject = cert.fields.subject;
                let names = |store: &RootCertStore| -> Vec<_> {
                    let anchors = store.anchors_with_subject(subject);
                    anchors.flat_map(|a| a.names().cloned()).collect()
                };
                assert_eq!(names(&store), names(&bundled));
                limited += names(&store).len();
            }
            assert_ne!(limited, 0);
        }

        #[cfg(unix)]
        #[test]
        fn a_dangling_hash_link_reports_the_read_error() {
            let scratch = straumr_test_support::Scratch::new("dangling");
            let dir = scratch.path();
            let link = dir.join("00000001.0");
            std::os::unix::fs::symlink("missing.pem", &link).unwrap();
            let bundle = dir.join("bundle.pem");
            std::fs::write(&bundle, pem()).unwrap();
            let mut store = RootCertStore::new();
            let report = store.add_native_roots_from(Some(&bundle), Some(&[dir.to_path_buf()]));
            assert_eq!(report.loaded, 1);
            let [skipped] = &report.skipped[..] else {
                panic!("{report:?}");
            };
            assert_eq!(skipped.path, link);
            assert_eq!(skipped.index, None);
            assert!(
                matches!(&skipped.reason, SkipReason::Io(e) if e.kind() == ErrorKind::NotFound)
            );
        }

        #[test]
        fn an_installed_root_already_in_the_store_is_usable_once() {
            let scratch = straumr_test_support::Scratch::new("overlap");
            let bundle = scratch.path().join("bundle.pem");
            let root = pem();
            let mut store = RootCertStore::new();
            store.add_pem(&root).unwrap();
            std::fs::write(&bundle, &root).unwrap();
            let report = store.add_native_roots_from(Some(&bundle), Some(&[]));
            assert!(report.skipped.is_empty());
            assert_eq!(report.into_result().unwrap(), 0);
            assert_eq!(store.len(), 1);

            // A different certificate with the very same subject still counts.
            std::fs::write(&bundle, alloc::format!("{root}{}", pem())).unwrap();
            let report = store.add_native_roots_from(Some(&bundle), Some(&[]));
            assert_eq!(report.into_result().unwrap(), 1);
            assert_eq!(store.len(), 2);
        }

        fn read_bundle(bundle: &str) -> NativeRoots {
            let mut store = RootCertStore::new();
            let mut report = NativeRoots::default();
            add_file(
                &mut store,
                &mut HashMap::new(),
                &mut report,
                Path::new("bundle.pem"),
                bundle.as_bytes(),
            );
            assert_eq!(store.len(), report.loaded);
            report
        }

        #[test]
        fn a_broken_block_does_not_consume_the_next_certificate() {
            let good = pem();
            let broken = "-----BEGIN CERTIFICATE-----\nAA==\n";
            for (bundle, loaded, index) in [
                (alloc::format!("{broken}{good}"), 1, 0),
                (alloc::format!("{good}{broken}"), 1, 1),
                (broken.to_string(), 0, 0),
            ] {
                let report = read_bundle(&bundle);
                assert_eq!(report.loaded, loaded);
                let [skipped] = &report.skipped[..] else {
                    panic!("{report:?}");
                };
                assert_eq!(skipped.index, Some(index));
                let unterminated =
                    matches!(skipped.reason, SkipReason::Pem(PemError::Unterminated));
                assert!(unterminated);
            }
            for prefix in ["", broken] {
                let report = read_bundle(&alloc::format!("{prefix}# {good}"));
                assert_eq!(report.loaded, 0);
                assert_eq!(report.skipped.len(), 1);
            }
        }

        /// Files that were joined without a line end between them.
        #[test]
        fn a_block_can_follow_another_in_its_line() {
            let (first, second) = (pem(), pem());
            let report = read_bundle(&[first.trim_end(), &second].concat());
            assert_eq!(report.loaded, 2, "{report:?}");
            assert!(report.skipped.is_empty());
        }

        /// The comments of a bundle are of no concern, and neither is their encoding.
        #[test]
        fn text_that_is_not_utf8_costs_no_certificate() {
            let read = |bytes: &[u8]| {
                let mut report = NativeRoots::default();
                add_file(
                    &mut RootCertStore::new(),
                    &mut HashMap::new(),
                    &mut report,
                    Path::new("bundle.pem"),
                    bytes,
                );
                report
            };
            let latin1 = &b"# Autorit\xe9 Racine\n"[..];
            let (first, second) = (pem(), pem());
            let bundle = [latin1, first.as_bytes(), latin1, second.as_bytes()].concat();
            let report = read(&bundle);
            assert_eq!(report.loaded, 2, "{report:?}");
            assert!(report.skipped.is_empty());

            // Inside a certificate it does count.
            let broken = first.replace("MI", "??").into_bytes();
            let broken = broken.iter().map(|&b| if b == b'?' { 0xe9 } else { b });
            let report = read(&broken.collect::<Vec<_>>());
            assert_eq!(report.loaded, 0);
            assert!(matches!(
                report.skipped[0].reason,
                SkipReason::Pem(PemError::Base64)
            ));
            for (bytes, text) in [(latin1, false), (&b"# nothing"[..], true)] {
                let report = read(bytes);
                let [skipped] = &report.skipped[..] else {
                    panic!("{report:?}");
                };
                assert_eq!(matches!(skipped.reason, SkipReason::NoCertificate), text);
                assert_eq!(matches!(skipped.reason, SkipReason::UnknownFormat), !text);
            }
        }

        /// The tag of a SEQUENCE is the digit 0. A file of DER is never searched for PEM, not even
        /// if it is refused, since what is within it is no root that anybody installed.
        #[test]
        fn text_can_begin_with_the_digit_0_and_der_is_never_text() {
            use crate::x509::{CertSigner, Certificate, DistinguishedName, Extension};
            use crate::x509::{Time, Validity};
            let read = |bytes: &[u8]| {
                let mut store = RootCertStore::new();
                let mut report = NativeRoots::default();
                let path = Path::new("bundle.pem");
                add_file(&mut store, &mut HashMap::new(), &mut report, path, bytes);
                assert_eq!(store.len(), report.loaded);
                let skipped = report.skipped.into_iter().map(|s| (s.index, s.reason));
                (report.loaded, skipped.collect::<Vec<_>>())
            };
            let good = pem();
            // The last two are in Latin-1 and in Shift-JIS.
            for before in [
                &b"0 roots\n"[..],
                b"0\r\n\t\n",
                b"01 Root\n",
                b"0\xe9\n",
                b"0\x81\x46\n",
            ] {
                let (loaded, skipped) = read(&[before, good.as_bytes()].concat());
                assert_eq!(loaded, 1, "{before:02x?}");
                assert!(skipped.is_empty());
                let (_, skipped) = read(before);
                let [(None, reason)] = &skipped[..] else {
                    panic!("{skipped:?}");
                };
                let text = core::str::from_utf8(before).is_ok();
                assert_eq!(matches!(reason, SkipReason::NoCertificate), text);
                assert_eq!(matches!(reason, SkipReason::UnknownFormat), !text);
            }

            // One with a whole block of PEM in it, and one that is refused besides.
            let key = crate::test_util::p384_key(b"nested");
            let nested = |critical| {
                let comment = Extension {
                    oid: straumr_crypto::oid!(1, 2, 3, 4).into(),
                    critical,
                    value: [b"\n", good.as_bytes()].concat(),
                };
                let valid = Validity::new(Time::from_unix(1), Time::from_unix(2));
                let name = DistinguishedName::common_name("nested");
                let signer = CertSigner::Ecdsa(&key);
                Certificate::self_signed_with_extensions(&signer, &name, &valid, 1, &[comment])
                    .unwrap()
                    .to_der()
                    .to_vec()
            };
            let sound = nested(false);
            let (loaded, skipped) = read(&sound);
            assert_eq!((loaded, skipped.len()), (1, 0));
            let mut damaged = alloc::vec![nested(true), [&sound[..], b"\n"].concat()];
            damaged.push(sound[..sound.len() - 1].to_vec());
            // Of the outer length: indefinite, not the shortest, and a short one.
            assert_eq!(sound[..2], [0x30, 0x82]);
            for (length, rest) in [(&[0x80][..], 4), (&[0x84, 0, 0], 2), (&[2], 2)] {
                damaged.push([&[0x30], length, &sound[rest..]].concat());
            }
            for file in damaged {
                let (loaded, skipped) = read(&file);
                assert_eq!(loaded, 0);
                assert!(matches!(skipped[..], [(None, SkipReason::Refused(_))]));
            }
        }

        #[test]
        fn environment_overrides_each_source_independently() {
            let resolve = |file: &str, dirs: &str| {
                Sources::resolve(|name| match name {
                    ENV_FILE => Some(file.into()),
                    ENV_DIR => Some(dirs.into()),
                    _ => panic!("unexpected variable {name}"),
                })
            };
            let defaults = Sources::resolve(|_| None);
            let empty = resolve("", "");
            assert_eq!(empty.files, defaults.files);
            assert_eq!(empty.dirs, defaults.dirs);
            let file = resolve("bundle", "");
            assert_eq!(file.files, [PathBuf::from("bundle")]);
            assert_eq!(file.dirs, defaults.dirs);
            let dirs = resolve("", "certs");
            assert_eq!(dirs.files, defaults.files);
            assert_eq!(dirs.dirs, [PathBuf::from("certs")]);
            let separators = std::env::join_paths(["", ""]).unwrap();
            let none = resolve("", separators.to_str().unwrap());
            assert!(none.explicit_dirs && none.dirs.is_empty());
        }

        #[test]
        fn root_file_limits() {
            let dir = straumr_test_support::Scratch::new("root-limits");
            let path = dir.path().join("roots");
            std::fs::write(&path, b"abc").unwrap();
            assert_eq!(read_root_file(&path, 3).unwrap(), b"abc");
            for limit in [MAX_HASHED_FILE_BYTES, MAX_BUNDLE_BYTES] {
                std::fs::File::create(&path)
                    .unwrap()
                    .set_len(limit + 1)
                    .unwrap();
                assert!(matches!(
                    read_root_file(&path, limit),
                    Err(SkipReason::TooLarge)
                ));
            }
            let sources = Sources::with_overrides(Some(&path), Some(&[]));
            let error = load(&mut RootCertStore::new(), &sources)
                .into_result()
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }

        #[test]
        fn an_empty_entry_names_no_directory() {
            let joined = |dirs: &[&str]| std::env::join_paths(dirs).unwrap();
            for (value, expected) in [
                (joined(&["a", ""]), &["a"][..]),
                (joined(&["", "a", "", "b"]), &["a", "b"]),
                (joined(&["", ""]), &[]),
            ] {
                let expected: Vec<_> = expected.iter().map(PathBuf::from).collect();
                assert_eq!(listed_dirs(&value), expected);
            }
        }

        #[test]
        fn each_refused_root_is_reported_where_it_was_found() {
            let bad = straumr_crypto::der::pem_encode("CERTIFICATE", &[0x30, 0]);
            let report = read_bundle(&bad.repeat(2));
            assert_eq!(report.loaded, 0);
            assert_eq!(report.skipped.len(), 2);
            for (index, skipped) in report.skipped.iter().enumerate() {
                assert_eq!(skipped.index, Some(index));
                assert!(matches!(skipped.reason, SkipReason::Refused(_)));
            }
        }

        #[test]
        fn named_directory_missing_rolls_back_bundle() {
            let dir = straumr_test_support::Scratch::new("named-directory");
            let bundle = dir.path().join("bundle.pem");
            std::fs::write(&bundle, pem()).unwrap();
            let missing = dir.path().join("missing");
            let sources = Sources {
                files: alloc::vec![bundle],
                first_file_only: true,
                dirs: alloc::vec![missing.clone()],
                explicit_dirs: true,
                env: false,
            };
            let mut store = RootCertStore::new();
            let error = load(&mut store, &sources).into_result().unwrap_err();
            assert_eq!(store.len(), 0);
            assert_eq!(error.kind(), ErrorKind::NotFound);
            // The path is the setting's value, which the caller has.
            let said = alloc::format!("{error} {error:?}");
            assert!(said.contains("a given directory"), "{said}");
            assert!(!said.contains(&missing.display().to_string()), "{said}");
        }

        /// Only where there is no place to look may the native roots be left
        /// out. A bundle that is missing, unreadable or empty stays an error
        /// beside other roots, and changes nothing.
        #[test]
        fn native_roots_are_left_out_only_with_nowhere_to_look() {
            let scratch = straumr_test_support::Scratch::new("expected");
            let dir = scratch.path();
            let (empty, bundle) = (dir.join("empty.pem"), dir.join("bundle.pem"));
            std::fs::write(&empty, "").unwrap();
            std::fs::write(&bundle, pem()).unwrap();
            let missing = dir.join("missing");
            let sources = |files: &[&PathBuf], dirs: &[&PathBuf], named: bool| Sources {
                files: files.iter().copied().cloned().collect(),
                first_file_only: !named,
                dirs: dirs.iter().copied().cloned().collect(),
                explicit_dirs: named,
                env: false,
            };
            let nowhere = sources(&[], &[], false);
            for (sources, expected) in [
                (&nowhere, Ok(0)),
                (&sources(&[&bundle], &[], false), Ok(1)),
                (&sources(&[&bundle], &[], true), Ok(1)),
                (
                    &sources(&[&missing], &[&missing], false),
                    Err(ErrorKind::NotFound),
                ),
                (&sources(&[&missing], &[], true), Err(ErrorKind::NotFound)),
                (&sources(&[], &[&missing], true), Err(ErrorKind::NotFound)),
                (&sources(&[&empty], &[], false), Err(ErrorKind::InvalidData)),
            ] {
                let mut store = RootCertStore::new();
                store
                    .add_der(straumr_crypto::der::pem_decode(&pem(), "CERTIFICATE").unwrap())
                    .unwrap();
                let result = add_if_expected(&mut store, sources);
                assert_eq!(
                    result.map(|()| store.len() - 1).map_err(|e| e.kind()),
                    expected
                );
                if expected.is_err() {
                    assert_eq!(store.len(), 1);
                }
            }
            // Asked for alone they are never left out.
            let alone = load(&mut RootCertStore::new(), &nowhere).into_result();
            assert_eq!(alone.unwrap_err().kind(), ErrorKind::NotFound);
        }

        /// Naming one source leaves the other to the known locations, of
        /// which only Unix has any.
        #[test]
        fn known_locations_are_those_of_unix() {
            let named = [PathBuf::from("named")];
            let sources = Sources::with_overrides(None, None);
            assert_eq!(sources.files.is_empty(), !HAS_KNOWN_LOCATIONS);
            assert_eq!(sources.dirs.is_empty(), !HAS_KNOWN_LOCATIONS);
            let sources = Sources::with_overrides(Some(&named[0]), None);
            assert_eq!(sources.files, named);
            assert_eq!(sources.dirs.is_empty(), !HAS_KNOWN_LOCATIONS);
            let sources = Sources::with_overrides(None, Some(&named));
            assert_eq!(sources.files.is_empty(), !HAS_KNOWN_LOCATIONS);
            assert_eq!(sources.dirs, named);
        }

        /// Whoever names a file and no directory trusts what is in it and nothing else, also
        /// where the system has a verifier of its own. Without the file nobody is trusted.
        #[test]
        fn a_named_file_is_all_that_is_trusted_on_every_system() {
            use crate::tls::{ClientConfig, ClientPolicy, ReferenceName, Trust};
            use crate::x509::{Certificate, Time, Validity};
            let valid = Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2044, 1, 1, 0, 0, 0),
            );
            let server = || {
                Certificate::loopback_server(&valid, &["localhost"])
                    .unwrap()
                    .0
            };
            let (known, stranger) = (server(), server());
            let scratch = straumr_test_support::Scratch::new("named-alone");
            let file = scratch.path().join("roots.pem");
            std::fs::write(
                &file,
                straumr_crypto::der::pem_encode("CERTIFICATE", known.to_der()),
            )
            .unwrap();
            let mut roots = RootCertStore::new();
            let report = roots.add_native_roots_from(Some(&file), Some(&[]));
            assert_eq!((report.into_result().unwrap(), roots.len()), (1, 1));
            let config =
                ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap());
            let policy = config.build().unwrap().server_policy().unwrap();
            let now = Time::utc(2026, 1, 1, 0, 0, 0);
            let name = ReferenceName::parse("localhost").unwrap();
            for (cert, trusted) in [(&known, true), (&stranger, false)] {
                let chain = [cert.to_der().to_vec()];
                let verdict = policy.verify_server_chain(&chain, &name, &now);
                assert_eq!(verdict.is_ok(), trusted, "{verdict:?}");
            }

            let absent = scratch.path().join("absent.pem");
            let mut roots = RootCertStore::new();
            let report = roots.add_native_roots_from(Some(&absent), Some(&[]));
            let error = report.into_result().unwrap_err();
            assert_eq!(error.kind(), ErrorKind::NotFound);
            assert!(roots.is_empty());
        }

        /// A named file that is missing is reported, not silently passed.
        #[test]
        fn named_file_missing() {
            let dir = straumr_test_support::Scratch::new("named");
            let sources = Sources {
                files: alloc::vec![dir.path().join("absent.pem")],
                first_file_only: false,
                dirs: alloc::vec![dir.path().to_path_buf()],
                explicit_dirs: false,
                env: false,
            };
            std::fs::write(dir.path().join("00000000.0"), pem()).unwrap();
            let mut store = RootCertStore::new();
            let report = load(&mut store, &sources);
            assert_eq!(store.len(), 0);
            assert_eq!(report.skipped.len(), 1);
            let e = report.into_result().unwrap_err();
            assert_eq!(e.kind(), ErrorKind::NotFound);
            assert!(e.to_string().contains("given file"), "{e}");
        }

        fn cause(error: &std::io::Error) -> &RootsError {
            error.get_ref().unwrap().downcast_ref().unwrap()
        }

        /// A failure keeps its reason, and names the variable only if that is where
        /// the source comes from.
        #[test]
        fn an_unusable_named_file_says_why() {
            let dir = straumr_test_support::Scratch::new("unreadable");
            // A directory is no regular file. Unlike a file without permission it
            // also fails for root.
            for (env, expected) in [(true, RootSetting::EnvFile), (false, RootSetting::File)] {
                let sources = Sources {
                    env,
                    ..Sources::with_overrides(Some(dir.path()), Some(&[]))
                };
                let report = load(&mut RootCertStore::new(), &sources);
                assert!(matches!(report.skipped[0].reason, SkipReason::NotAFile));
                let error = report.into_result().unwrap_err();
                assert_eq!(error.kind(), ErrorKind::InvalidData);
                let RootsError::Unreadable { setting, source } = cause(&error) else {
                    panic!("{error:?}");
                };
                assert_eq!(*setting, expected);
                let reason = source.get_ref().unwrap().downcast_ref::<SkipReason>();
                assert!(matches!(reason, Some(SkipReason::NotAFile)));
                assert_eq!(error.to_string().contains(ENV_FILE), env);
            }
        }

        #[test]
        fn a_parse_error_does_not_hide_the_first_read_error() {
            let dir = straumr_test_support::Scratch::new("mixed-errors");
            let bundle = dir.path().join("bundle.pem");
            std::fs::write(&bundle, "no certificates").unwrap();
            let sources = Sources {
                dirs: alloc::vec![bundle.clone()],
                ..Sources::with_overrides(Some(&bundle), None)
            };
            let system = std::fs::read_dir(&bundle).unwrap_err();
            let report = load(&mut RootCertStore::new(), &sources);
            assert!(matches!(
                report.skipped[0].reason,
                SkipReason::NoCertificate
            ));
            let error = report.into_result().unwrap_err();
            assert_eq!(error.kind(), system.kind());
            let RootsError::Unusable(Some(SkipReason::Io(source))) = cause(&error) else {
                panic!("{error:?}");
            };
            assert_eq!(source.raw_os_error(), system.raw_os_error());
        }

        /// A usual place that is there and cannot be read is not a missing one.
        #[test]
        fn an_unreadable_usual_place_is_not_called_missing() {
            let dir = straumr_test_support::Scratch::new("unreadable-usual");
            let sources = Sources {
                files: alloc::vec![dir.path().join("missing"), dir.path().to_path_buf()],
                ..Sources::with_overrides(None, Some(&[]))
            };
            let error = load(&mut RootCertStore::new(), &sources)
                .into_result()
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            assert!(matches!(
                cause(&error),
                RootsError::Unusable(Some(SkipReason::NotAFile))
            ));
        }

        /// A label comes from the file, which may be something else entirely.
        #[test]
        fn nothing_from_a_file_is_quoted() {
            const MARKER: &str = "hunter2";
            let dir = straumr_test_support::Scratch::new("marker");
            let file = dir.path().join("roots.pem");
            let label = alloc::format!("{MARKER} CERTIFICATE");
            let body = alloc::format!("-----BEGIN {label}-----\nAA==\n-----END {label}-----\n");
            std::fs::write(&file, body).unwrap();
            let sources = Sources::with_overrides(Some(&file), Some(&[]));
            let report = load(&mut RootCertStore::new(), &sources);
            let skipped = &report.skipped[0];
            let other = PemError::OtherLabel { found: None };
            assert!(matches!(skipped.reason, SkipReason::Pem(cause) if cause == other));
            assert_eq!(skipped.index, Some(0));
            let mut said = alloc::format!("{skipped} {skipped:?}");
            assert!(said.contains("the PEM block cannot be used"), "{said}");
            let error = report.into_result().unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            said += &alloc::format!("{error} {error:?}");
            let mut next = std::error::Error::source(&error);
            while let Some(cause) = next {
                said += &alloc::format!("{cause}");
                next = cause.source();
            }
            assert!(!said.contains(MARKER), "{said}");
        }

        /// A usual directory that is there and empty gives no reason but itself.
        /// One that was named is told that it has no hash names.
        #[test]
        fn an_empty_directory_holds_no_usable_root() {
            let dir = straumr_test_support::Scratch::new("empty-directory");
            for explicit_dirs in [false, true] {
                let sources = Sources {
                    files: Vec::new(),
                    explicit_dirs,
                    ..Sources::with_overrides(None, Some(&[dir.path().to_path_buf()]))
                };
                let error = load(&mut RootCertStore::new(), &sources)
                    .into_result()
                    .unwrap_err();
                let cause = cause(&error);
                assert!(
                    matches!(
                        (explicit_dirs, cause),
                        (false, RootsError::Unusable(None))
                            | (true, RootsError::Unusable(Some(SkipReason::NoHashedFiles)))
                    ),
                    "{cause:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{PemError, PemLabel, PemRootsError, StoreError};

    fn pem() -> alloc::string::String {
        use crate::x509::{Certificate, Time, Validity};
        let valid = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2044, 1, 1, 0, 0, 0),
        );
        Certificate::loopback_server(&valid, &[])
            .unwrap()
            .0
            .to_pem()
    }

    /// The certificates that can be used are added, and the others named with what
    /// `add_pem` says of each.
    #[test]
    fn a_text_of_roots_is_added_with_a_report() {
        use straumr_crypto::der::pem_encode;
        let (one, two) = (pem(), pem());
        let request = pem_encode(PemLabel::CertificateRequest, &[0x30, 0]);
        let bad = pem_encode(PemLabel::Certificate, &[0x30, 0]);
        let trusted = one.replace(" CERT", " TRUSTED CERT");
        let cut = one.replace("-----END CERTIFICATE-----", "");
        let text = [&request, &one, &bad, &trusted, &cut, &two, &one]
            .map(|s| &**s)
            .concat();
        let mut store = super::RootCertStore::new();
        let report = store.add_all_pem(&text).unwrap();
        assert_eq!((report.accepted, report.loaded, store.len()), (3, 2, 2));
        let indices: alloc::vec::Vec<_> = report.skipped.iter().map(|s| s.index).collect();
        assert_eq!(indices, [1, 2, 3]);
        for (skipped, alone) in report.skipped.iter().zip([&bad, &trusted, &cut]) {
            assert_eq!(Err(skipped.reason.clone()), store.add_pem(alone));
        }
        let again = store.add_all_pem(&two).unwrap();
        assert_eq!((again.accepted, again.loaded), (1, 0));

        let refused = store.add_all_pem(&[&*bad, &*cut].concat()).unwrap_err();
        assert!(
            core::error::Error::source(&refused)
                .unwrap()
                .is::<StoreError>()
        );
        let PemRootsError::Refused(skipped) = refused else {
            panic!("{refused:?}");
        };
        assert_eq!(skipped.len(), 2);
        let found = Some(PemLabel::CertificateRequest);
        for (text, expected) in [
            ("", PemError::NoBlock),
            (&request, PemError::OtherLabel { found }),
        ] {
            let error = store.add_all_pem(text).unwrap_err();
            assert!(matches!(error, PemRootsError::NoCertificate(cause) if cause == expected));
        }
        assert_eq!(store.len(), 2);
    }

    /// Whoever adds a root grants it all that it says, as with `add_pem`.
    #[cfg(feature = "webpki-roots")]
    #[test]
    fn a_root_that_is_added_by_hand_loses_the_limit_of_mozilla() {
        let mut store = super::RootCertStore::mozilla();
        let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter();
        let limited = roots
            .map(AsRef::<[u8]>::as_ref)
            .find(|der| super::imposed_names(&straumr_crypto::hash::sha256(der)).is_some())
            .unwrap();
        let text = straumr_crypto::der::pem_encode(PemLabel::Certificate, limited);
        let subject = crate::x509::Certificate::decode_checked(limited)
            .unwrap()
            .fields
            .subject;
        let names = |store: &super::RootCertStore| {
            let anchors = store.anchors_with_subject(subject);
            anchors.map(|a| a.names().count()).sum::<usize>()
        };
        let before = names(&store);
        let report = store.add_all_pem(&text).unwrap();
        assert_eq!((report.accepted, report.loaded), (1, 0));
        assert_eq!(names(&store), before - 1);
    }

    /// Every root of the bundle is accounted for by name. A new version of
    /// `webpki-root-certs` with a root that this crate cannot use fails here. Mend the
    /// parser, or add the fingerprint and the reason to `REFUSED` if it is refused
    /// on purpose.
    #[cfg(feature = "webpki-roots")]
    #[test]
    fn mozilla_bundle() {
        use alloc::{collections::BTreeSet, format, string::String, vec::Vec};
        /// By SHA-256 fingerprint, with the reason as `why` puts it.
        const REFUSED: &[(&str, &str)] = &[];
        let why = |reason: &crate::tls::StoreError| match reason {
            // Its `Debug` leaves the identifier out.
            crate::tls::StoreError::UnsupportedCritical(extension) => {
                format!("critical {}", extension.oid())
            }
            reason => format!("{reason:?}"),
        };
        let bundle = webpki_root_certs::TLS_SERVER_ROOT_CERTS;
        let mut store = super::RootCertStore::new();
        let report = store.add_webpki_roots();
        let mut unexpected: Vec<String> = Vec::new();
        let mut expected = REFUSED.to_vec();
        for root in &report.skipped {
            let why = why(&root.reason);
            let print = format!(
                "{}",
                super::CertSha256(straumr_crypto::hash::sha256(root.der))
            );
            let known = expected
                .iter()
                .position(|expected| *expected == (print.as_str(), why.as_str()));
            if let Some(known) = known {
                expected.remove(known);
                continue;
            }
            // Its name can be the very thing that is not understood.
            let name = crate::x509::Certificate::from_der(root.der.to_vec())
                .and_then(|cert| cert.subject());
            unexpected.push(format!("{name:?} {print}: {why}"));
        }
        assert!(unexpected.is_empty(), "not loaded: {unexpected:#?}");
        assert!(expected.is_empty(), "no longer refused: {expected:#?}");
        let distinct: BTreeSet<_> = bundle.iter().map(AsRef::<[u8]>::as_ref).collect();
        assert_eq!(report.loaded + REFUSED.len(), distinct.len());
        assert_eq!(report.loaded, store.len());
        assert!(report.loaded > 100, "{} roots", report.loaded);
        assert_eq!(super::RootCertStore::mozilla().len(), report.loaded);

        let again = store.add_webpki_roots();
        assert_eq!((again.loaded, again.skipped.len()), (0, REFUSED.len()));
        assert_eq!(store.len(), report.loaded);
    }

    /// `webpki-roots` publishes the same roots with the name constraints that Mozilla
    /// imposes on some, which no certificate says. A new one there, or one that is
    /// lifted, fails here. Mend `imposed_names`.
    #[cfg(feature = "webpki-roots")]
    #[test]
    fn bundled_roots_have_the_constraints_of_mozilla() {
        use crate::{tls::pki::TrustAnchor, x509::NameConstraints};
        use alloc::{collections::BTreeMap, vec::Vec};
        use straumr_crypto::der::encode_sequence;
        // By subject and key, as often as there are certificates for them.
        type Names = Vec<NameConstraints>;
        let mut expected: BTreeMap<_, Vec<Names>> = BTreeMap::new();
        for root in webpki_roots::TLS_SERVER_ROOTS {
            let imposed = root.name_constraints.as_ref();
            let imposed =
                imposed.map(|der| NameConstraints::from_der(&encode_sequence(der)).unwrap());
            expected
                .entry((
                    encode_sequence(&root.subject),
                    encode_sequence(&root.subject_public_key_info),
                ))
                .or_default()
                .push(imposed.into_iter().collect());
        }
        let store = super::RootCertStore::mozilla();
        let mut constrained = 0;
        for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
            let bare = crate::x509::Certificate::decode_checked(der).unwrap();
            let bare = TrustAnchor::new(bare).unwrap();
            let loaded = store
                .anchors_with_subject(&bare.subject_der)
                .find(|anchor| anchor.cert_sha256 == bare.cert_sha256)
                .unwrap();
            let listed = expected
                .get_mut(&(bare.subject_der.clone(), bare.spki_der.clone()))
                .and_then(Vec::pop)
                .unwrap_or_else(|| {
                    panic!(
                        "{} is not in webpki-roots",
                        super::CertSha256(bare.cert_sha256)
                    )
                });
            let own = bare.names().cloned();
            let wanted: Vec<_> = own.chain(listed).collect();
            constrained += usize::from(!wanted.is_empty());
            let names: Vec<_> = loaded.names().cloned().collect();
            assert_eq!(names, wanted, "{}", super::CertSha256(bare.cert_sha256));
        }
        assert!(expected.values().all(Vec::is_empty), "only in webpki-roots");
        // Or this would compare nothing with nothing.
        assert_ne!(constrained, 0);
    }

    /// A root that cannot be used costs none of the others and is named.
    #[cfg(feature = "webpki-roots")]
    #[test]
    fn a_bundled_root_that_is_left_out_is_reported() {
        let good = webpki_root_certs::TLS_SERVER_ROOT_CERTS[0].as_ref();
        let bad: &'static [u8] = &[0x30, 0];
        let mut store = super::RootCertStore::new();
        let report = store.add_bundle([bad, good, good].into_iter());
        assert_eq!((report.loaded, store.len()), (1, 1));
        let [skipped] = &report.skipped[..] else {
            panic!("{report:?}");
        };
        assert_eq!(skipped.der, bad);
        assert_eq!(
            alloc::format!("{skipped}"),
            "e4f60d0aa6d7f3d3b6a6494b1c861b99f649c6f9ec51abaf201b20f297327c95: \
             the trust anchor is not a usable certificate"
        );
    }

    /// The union is never empty: a store that trusts nobody would blame every
    /// server for what this build lacks.
    #[test]
    fn configured_has_roots_or_fails() {
        let result = super::RootCertStore::configured();
        if let Ok(store) = &result {
            assert!(!store.is_empty());
        }
        // With `native-roots` the rest is up to the host and its environment.
        if cfg!(not(feature = "native-roots")) {
            assert_eq!(result.is_ok(), cfg!(feature = "webpki-roots"));
        }
        // Whatever it is, it is still there for whoever has it as an I/O error.
        if let Err(error) = result {
            let (kind, text) = (error.kind(), alloc::format!("{error:?}"));
            let error = std::io::Error::from(error);
            let inner: &super::RootsError = error.get_ref().unwrap().downcast_ref().unwrap();
            assert_eq!((error.kind(), alloc::format!("{inner:?}")), (kind, text));
        }
        let none = std::io::Error::from(super::RootsError::NoSource);
        assert_eq!(none.kind(), std::io::ErrorKind::NotFound);
        assert!(none.get_ref().unwrap().is::<super::RootsError>());
    }

    #[cfg(all(feature = "native-roots", target_os = "linux"))]
    #[test]
    #[ignore = "reads the trusted roots of the host"]
    fn native_bundle() {
        let mut store = super::RootCertStore::new();
        let loaded = store.add_native_roots().unwrap();
        std::eprintln!("loaded {loaded} native certificates");
        assert!(loaded > 0);
    }
}
