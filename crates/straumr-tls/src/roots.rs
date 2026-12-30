/// A text that is no fingerprint: one has exactly 64 hexadecimal digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct InvalidFingerprint;

impl core::fmt::Display for InvalidFingerprint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a SHA-256 fingerprint is 64 hexadecimal digits")
    }
}

impl core::error::Error for InvalidFingerprint where Self: Send + Sync + 'static {}

macro_rules! fingerprint {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 32]);
        impl $name {
            /// The digest in network byte order.
            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl core::borrow::Borrow<[u8; 32]> for $name {
            fn borrow(&self) -> &[u8; 32] {
                self.as_bytes()
            }
        }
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

/// Legacy certificate thumbprint for JWT x5t. Never used as a trust anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CertSha1([u8; 20]);
impl From<&crate::x509::Certificate> for CertSha1 {
    fn from(cert: &crate::x509::Certificate) -> Self {
        Self(straumr_crypto::hash::sha1(cert.to_der()))
    }
}
impl CertSha1 {
    pub fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }
}

impl CertSha256 {
    /// Includes unparseable certificates received or refused at ingress.
    pub(crate) fn of_der(der: &[u8]) -> Self {
        Self(straumr_crypto::hash::sha256(der))
    }
}
impl From<crate::x509::SpkiRef<'_>> for SpkiSha256 {
    fn from(spki: crate::x509::SpkiRef<'_>) -> Self {
        Self(straumr_crypto::hash::sha256(spki.as_bytes()))
    }
}
impl SpkiSha256 {
    pub(crate) fn compressed(key: &straumr_crypto::ec::EcPublicKey) -> Self {
        Self(straumr_crypto::hash::sha256(&key.compressed_spki_der()))
    }
}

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
pub(crate) fn imposed_names(fingerprint: CertSha256) -> Option<crate::x509::NameConstraints> {
    use crate::x509::{NameConstraints, NameSubtrees};
    /// TUBITAK Kamu SM SSL Kok Sertifikasi - Surum 1, of the Turkish government.
    const TUBITAK: [u8; 32] = [
        0x46, 0xed, 0xc3, 0x68, 0x90, 0x46, 0xd5, 0x3a, 0x45, 0x3f, 0xb3, 0x10, 0x4a, 0xb8, 0x0d,
        0xca, 0xec, 0x65, 0x8b, 0x26, 0x60, 0xea, 0x16, 0x29, 0xdd, 0x7e, 0x86, 0x79, 0x90, 0x64,
        0x87, 0x16,
    ];
    (fingerprint == CertSha256(TUBITAK)).then(|| NameConstraints {
        permitted: NameSubtrees {
            dns: alloc::vec![".tr".into()],
            ..NameSubtrees::default()
        },
        ..NameConstraints::default()
    })
}

/// Zero-based position among PEM certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PemIndex(pub usize);
impl core::fmt::Display for PemIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

/// Only certificate blocks consume an index, even when decoding fails.
struct Certificates<'a> {
    blocks: der::PemBlocks<'a>,
    count: usize,
    other: Option<PemError>,
}

impl<'a> Certificates<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            blocks: pem_blocks(text),
            count: 0,
            other: None,
        }
    }

    fn no_certificate(&self) -> Option<PemError> {
        (self.count == 0).then(|| self.other.unwrap_or(PemError::NoBlock))
    }
}

impl Iterator for Certificates<'_> {
    type Item = (PemIndex, Result<alloc::vec::Vec<u8>, PemError>);

    fn next(&mut self) -> Option<Self::Item> {
        for block in self.blocks.by_ref() {
            if block.is_certificate() {
                let index = PemIndex(self.count);
                self.count += 1;
                return Some((index, block.decode_as(PemLabel::Certificate)));
            }
            if self.count == 0 && self.other.is_none() {
                self.other = block.decode_as(PemLabel::Certificate).err();
            }
        }
        None
    }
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
        let (mut accepted, mut relaxed, mut skipped) = (0, 0, alloc::vec::Vec::new());
        let mut blocks = Certificates::new(pem);
        for (index, decoded) in blocks.by_ref() {
            let added = decoded
                .map_err(|cause| StoreError::Certificate(der::Error::from(cause).into()))
                .and_then(|der| self.admit(&der, crate::tls::pki::Origin::MANUAL));
            match added {
                Ok(change) => {
                    accepted += 1;
                    relaxed += usize::from(change == crate::tls::pki::Admission::Relaxed);
                }
                Err(reason) => skipped.push(SkippedPem { index, reason }),
            }
        }
        if let Some(reason) = blocks.no_certificate() {
            return Err(PemRootsError::NoCertificate(reason));
        }
        if accepted == 0 {
            return Err(PemRootsError::Refused(skipped));
        }
        Ok(PemRoots {
            relaxed,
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
        Self::bundled().0.clone()
    }

    /// Results of loading the shared Mozilla bundle, available even if the
    /// application started observing diagnostics after initialization.
    #[cfg(feature = "webpki-roots")]
    pub fn mozilla_report() -> &'static WebpkiRoots {
        &Self::bundled().1
    }

    #[cfg(feature = "webpki-roots")]
    fn bundled() -> &'static (Self, WebpkiRoots) {
        static MOZILLA: std::sync::OnceLock<(RootCertStore, WebpkiRoots)> =
            std::sync::OnceLock::new();
        Self::cached_bundle(&MOZILLA, Self::add_webpki_roots)
    }

    #[cfg(feature = "webpki-roots")]
    fn cached_bundle(
        cache: &std::sync::OnceLock<(Self, WebpkiRoots)>,
        load: impl FnOnce(&mut Self) -> WebpkiRoots,
    ) -> &(Self, WebpkiRoots) {
        let mut initialized = false;
        let pair = cache.get_or_init(|| {
            let mut roots = Self::new();
            let report = load(&mut roots);
            initialized = true;
            (roots, report)
        });
        // Outside initialization so an application logger may request the roots.
        if initialized && !pair.1.skipped.is_empty() {
            straumr_diagnostics::report!(straumr_diagnostics::Event::TlsBundledRootsSkipped {
                count: pair.1.skipped.len()
            });
        }
        pair
    }

    /// The installed root bundle, without the compiled-in roots. Fails where
    /// there is none, which on Windows is always so unless the environment
    /// names one, see
    /// [`add_native_roots_reporting`](Self::add_native_roots_reporting).
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    pub fn native() -> Result<Self, RootsError> {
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
    pub fn configured() -> Result<Self, RootsError> {
        Self::configured_loader()()
    }

    /// Capture the sources of [Self::configured] now, without opening files.
    /// Each call reads those locations anew, even after a previous failure.
    pub fn configured_loader() -> impl Fn() -> Result<Self, RootsError> + Send + Sync + 'static {
        #[cfg(feature = "native-roots")]
        let plan = native::RootPlan::from_env();
        move || {
            #[cfg(feature = "webpki-roots")]
            #[allow(unused_mut)]
            let mut roots = Self::mozilla();
            #[cfg(not(feature = "webpki-roots"))]
            #[allow(unused_mut)]
            let mut roots = Self::new();
            #[cfg(feature = "native-roots")]
            native::add_if_expected(&mut roots, &plan)?;
            if roots.is_empty() {
                return Err(RootsError::NoSource);
            }
            Ok(roots)
        }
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
            if let Err(reason) = self.admit(der, crate::tls::pki::Origin::BUNDLE) {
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
    /// The error is a [`RootsError`]: its kind is that of the failure to read
    /// a source that was named, `NotFound` if there is no source, and otherwise,
    /// if none gave a usable root, that of the first failure to read one or
    /// `InvalidData`.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    pub fn add_native_roots(&mut self) -> Result<usize, RootsError> {
        self.add_native_roots_reporting().outcome()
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
        native::load(self, &native::RootPlan::from_env())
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
        native::load(self, &native::RootPlan::with_overrides(file, dirs))
    }
}

/// What [`RootCertStore::add_all_pem`] did.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PemRoots {
    /// Existing roots whose bundle restrictions the explicit grant lifted.
    pub relaxed: usize,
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
    pub index: PemIndex,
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

impl core::error::Error for PemRootsError
where
    Self: Send + Sync + 'static,
{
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
#[derive(Clone)]
#[non_exhaustive]
pub struct SkippedRoot {
    /// The certificate as it is in the bundle.
    pub der: &'static [u8],
    pub reason: crate::tls::StoreError,
}

#[cfg(feature = "webpki-roots")]
impl core::fmt::Debug for SkippedRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(self, f)
    }
}

#[cfg(feature = "webpki-roots")]
impl core::fmt::Display for SkippedRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", CertSha256::of_der(self.der), self.reason)
    }
}

/// What [`RootCertStore::add_native_roots_reporting`] did.
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
#[derive(Clone, Default)]
#[non_exhaustive]
#[must_use = "check outcome() even when zero new roots were added"]
pub struct NativeRoots {
    loaded: usize,
    accepted: usize,
    /// Files and directories that were read, whether or not they held roots.
    sources: alloc::vec::Vec<std::path::PathBuf>,
    /// Counts by source and cause, including failures beyond the sample.
    summary: straumr_diagnostics::TlsRootLoad,
    stopped: Option<LoadStop>,
    /// First 64 failures in encounter order.
    skipped: alloc::vec::Vec<Skipped>,
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
#[derive(Clone)]
pub enum LoadStop {
    Limit(RootLimit),
    Required {
        setting: RootSetting,
        ordinal: RootSourceIndex,
    },
    Resolve(alloc::sync::Arc<std::io::Error>),
    Unreadable {
        setting: RootSetting,
        ordinal: RootSourceIndex,
        source: alloc::sync::Arc<std::io::Error>,
    },
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
impl core::fmt::Debug for LoadStop {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Limit(limit) => f.debug_tuple("Limit").field(limit).finish(),
            Self::Required { setting, ordinal } => f
                .debug_tuple("Required")
                .field(setting)
                .field(ordinal)
                .finish(),
            Self::Resolve(source) => f
                .debug_tuple("Resolve")
                .field(&Shown::new(&**source, crate::known))
                .finish(),
            Self::Unreadable {
                setting,
                ordinal,
                source,
            } => f
                .debug_struct("Unreadable")
                .field("setting", setting)
                .field("ordinal", ordinal)
                .field("source", &Shown::new(&**source, crate::known))
                .finish(),
        }
    }
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
impl core::fmt::Debug for NativeRoots {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NativeRoots")
            .field("loaded", &self.loaded())
            .field("accepted", &self.accepted())
            .field("rolled_back", &self.rolled_back())
            .field("sources", &self.sources.len())
            .field("skipped", &self.skipped.len())
            .field("stopped", &self.stopped)
            .finish()
    }
}

/// A file or a certificate in it that [`NativeRoots`] left out.
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
#[derive(Clone)]
#[non_exhaustive]
pub struct Skipped {
    pub path: std::path::PathBuf,
    /// The position of the certificate in the file, counting from 0, or
    /// `None` when the whole file was left out.
    pub index: Option<PemIndex>,
    pub reason: SkipReason,
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
impl core::fmt::Debug for Skipped {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Skipped")
            .field("index", &self.index)
            .field("reason", &self.reason)
            .finish()
    }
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
    TooLarge { limit: u64, observed: u64 },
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
            Self::TooLarge { .. } => "TooLarge",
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
            Self::TooLarge { limit, observed } => {
                return write!(f, "root file has at least {observed} bytes, limit {limit}");
            }
            Self::UnknownFormat => "neither PEM nor DER",
            Self::NoCertificate => "no certificate in file",
            Self::Pem(_) => "the PEM block cannot be used",
            Self::Refused(_) => "it cannot be a trust anchor",
        })
    }
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
impl core::error::Error for SkipReason
where
    Self: Send + Sync + 'static,
{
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

/// Why the root store could not be loaded. Conversion to an I/O error retains this cause.
///
/// For a source that was named and cannot be read it says which setting named it,
/// and in no case what a setting is or where anything lies.
/// `RootCertStore::add_native_roots_reporting` gives the paths too.
#[derive(Clone)]
#[non_exhaustive]
pub enum RootsError {
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    Stopped {
        reason: LoadStop,
        report: alloc::sync::Arc<NativeRoots>,
    },
    /// This build has no source of roots that applies here: none is compiled in, or only
    /// that of the installed ones, on a system without a known place for them and with
    /// nothing in the environment that names one.
    NoSource,
    /// There is neither a bundle nor a directory of roots.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    NotInstalled,
    /// No usable root. Reports the first read failure, or the first other
    /// reason for skipping an entry if all reads succeeded.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    Unusable {
        reason: Option<SkipReason>,
        report: alloc::sync::Arc<NativeRoots>,
    },
}

impl RootsError {
    /// Detailed load evidence. Paths are available here and omitted from
    /// ordinary error formatting.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    pub fn report(&self) -> Option<&NativeRoots> {
        match self {
            Self::Stopped { report, .. } | Self::Unusable { report, .. } => Some(report),
            Self::NoSource | Self::NotInstalled => None,
        }
    }

    /// Of the failure to read a source, `NotFound` without a source, and `InvalidData` for
    /// one that has no usable root.
    pub fn kind(&self) -> std::io::ErrorKind {
        match self {
            Self::NoSource => std::io::ErrorKind::NotFound,
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Stopped {
                reason: LoadStop::Resolve(source) | LoadStop::Unreadable { source, .. },
                ..
            } => source.kind(),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Stopped { .. } => std::io::ErrorKind::InvalidData,
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::NotInstalled => std::io::ErrorKind::NotFound,
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unusable {
                reason: Some(SkipReason::Io(cause)),
                ..
            } => cause.kind(),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unusable { .. } => std::io::ErrorKind::InvalidData,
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
            Self::Stopped { reason, .. } => reason.fmt(f),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::NotInstalled => f.write_str("NotInstalled"),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unusable { reason, .. } => f.debug_tuple("Unusable").field(reason).finish(),
        }
    }
}

impl core::fmt::Display for RootsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NoSource => "this build has no source of root certificates for this platform",
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Stopped {
                reason:
                    LoadStop::Unreadable {
                        setting, ordinal, ..
                    },
                ..
            } => match setting {
                RootSetting::EnvFile => {
                    return write!(
                        f,
                        "the root certificates {} names cannot be read",
                        native::ENV_FILE
                    );
                }
                RootSetting::EnvDirs => {
                    return write!(
                        f,
                        "directory #{} in {} cannot be read",
                        ordinal.0.saturating_add(1),
                        native::ENV_DIR
                    );
                }
                RootSetting::File => "the given file of root certificates cannot be read",
                RootSetting::Dirs => {
                    return write!(
                        f,
                        "a given directory of root certificates cannot be read (#{})",
                        ordinal.0.saturating_add(1)
                    );
                }
            },
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Stopped {
                reason: LoadStop::Limit(limit),
                ..
            } => return write!(f, "installed root load reached its {limit:?} limit"),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Stopped {
                reason: LoadStop::Required { setting, ordinal },
                ..
            } => {
                return write!(
                    f,
                    "required root source {setting:?} at index {} had no usable roots",
                    ordinal.0
                );
            }
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Stopped {
                reason: LoadStop::Resolve(_),
                ..
            } => "cannot resolve root source paths",
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::NotInstalled if !native::HAS_KNOWN_LOCATIONS => {
                "no known root file locations on this platform"
            }
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::NotInstalled => "no root certificate bundle or directory installed",
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unusable { .. } => "no usable root certificate",
        })
    }
}

impl core::error::Error for RootsError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::NoSource => None,
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Stopped {
                reason: LoadStop::Resolve(source) | LoadStop::Unreadable { source, .. },
                ..
            } => Some(&**source),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Stopped { .. } => None,
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unusable {
                reason: Some(reason),
                ..
            } => Some(reason),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::NotInstalled | Self::Unusable { reason: None, .. } => None,
        }
    }
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
impl Skipped {
    /// Include the escaped path for a trusted destination.
    pub fn with_path(&self) -> impl core::fmt::Display + '_ {
        core::fmt::from_fn(move |f| write!(f, "{:?}: {self}", self.path))
    }
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
#[test]
fn debug_omits_root_paths() {
    let skip = Skipped {
        path: "private-user\nfile".into(),
        index: Some(PemIndex(4)),
        reason: SkipReason::NotAFile,
    };
    let report = NativeRoots {
        skipped: alloc::vec![skip.clone();1000],
        ..Default::default()
    };
    let text = alloc::format!("{skip} {skip:?} {report:#?}");
    assert!(text.len() < 512 && !text.contains("private-user"));
    let detail = alloc::format!("{}", skip.with_path());
    assert!(detail.contains("private-user") && !detail.contains('\n'));
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
impl core::fmt::Display for Skipped {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.index {
            Some(i) => write!(f, "certificate #{i}: {}", self.reason),
            None => write!(f, "source: {}", self.reason),
        }
    }
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
impl NativeRoots {
    /// Newly inserted roots after commit.
    pub fn loaded(&self) -> usize {
        if self.stopped.is_none() {
            self.loaded
        } else {
            0
        }
    }
    /// Committed occurrences including duplicates.
    pub fn accepted(&self) -> usize {
        if self.stopped.is_none() {
            self.accepted
        } else {
            0
        }
    }
    /// Usable occurrences discarded on rollback.
    pub fn rolled_back(&self) -> usize {
        self.accepted - self.accepted()
    }
    pub fn stopped(&self) -> Option<&LoadStop> {
        self.stopped.as_ref()
    }
    pub fn summary(&self) -> straumr_diagnostics::TlsRootLoad {
        straumr_diagnostics::TlsRootLoad {
            aborted: self.stopped.is_some(),
            ..self.summary
        }
    }
    /// Files and directories read, including empty sources.
    pub fn sources(&self) -> &[std::path::PathBuf] {
        &self.sources
    }
    /// The first 64 failures in encounter order.
    pub fn skipped(&self) -> &[Skipped] {
        &self.skipped
    }
    #[cfg(all(feature = "system-trust", not(any(windows, target_os = "macos"))))]
    pub(crate) fn into_skipped(self) -> alloc::vec::Vec<Skipped> {
        self.skipped
    }
    /// Total number skipped, even when only a sample was kept.
    pub fn skipped_count(&self) -> usize {
        self.summary.unreadable + self.summary.malformed + self.summary.refused
    }

    #[cfg(test)]
    pub(crate) fn into_result(self) -> std::io::Result<usize> {
        self.outcome().map_err(std::io::Error::from)
    }

    /// Checks this load using the same rule as the native store constructor.
    /// Returns newly inserted roots. A duplicate-only load succeeds with zero.
    /// The report remains available on either outcome.
    pub fn outcome(&self) -> Result<usize, RootsError> {
        let error = if let Some(reason) = &self.stopped {
            RootsError::Stopped {
                reason: reason.clone(),
                report: self.clone().into(),
            }
        } else if self.accepted != 0 {
            return Ok(self.loaded);
        } else if self.sources.is_empty() && self.skipped.is_empty() {
            RootsError::NotInstalled
        } else {
            let reason = self
                .skipped
                .iter()
                .map(|s| &s.reason)
                .min_by_key(|reason| !matches!(reason, SkipReason::Io(_)))
                .cloned();
            RootsError::Unusable {
                reason,
                report: self.clone().into(),
            }
        };
        Err(error)
    }
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
mod native;
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
pub use native::{RootLimit, RootPlan, RootRequirement};

#[cfg(test)]
mod tests;

/// Zero-based source number within a root setting.
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootSourceIndex(pub usize);
