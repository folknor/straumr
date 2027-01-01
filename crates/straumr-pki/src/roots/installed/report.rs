//! What a load of installed roots did, and why it left out what it did.
use super::plan::{ENV_DIR, ENV_FILE, RootSetting};
use crate::pki::Admission;
use crate::{PemIndex, RootsError};
use std::path::Path;
use straumr_base::Shown;
use straumr_crypto::der::PemError;

/// Zero-based source number within a root setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootSourceIndex(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootLimit {
    Entries,
    Bytes,
    Certificates,
}

/// What [`RootPlan::load`](crate::RootPlan::load) did.
#[derive(Clone, Default)]
#[non_exhaustive]
#[must_use = "check outcome() even when zero new roots were added"]
pub struct NativeRoots {
    loaded: usize,
    /// Files and directories that were read, whether or not they held roots.
    sources: alloc::vec::Vec<std::path::PathBuf>,
    /// Counts by source and cause, including failures beyond the sample. The usable
    /// occurrences are here alone, by their place.
    summary: crate::model::PkiRootLoad,
    stopped: Option<LoadStop>,
    /// First 64 failures in encounter order.
    skipped: alloc::vec::Vec<Skipped>,
}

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
                .field(&Shown::new(&**source))
                .finish(),
            Self::Unreadable {
                setting,
                ordinal,
                source,
            } => f
                .debug_struct("Unreadable")
                .field("setting", setting)
                .field("ordinal", ordinal)
                .field("source", &Shown::new(&**source))
                .finish(),
        }
    }
}

impl core::fmt::Display for LoadStop {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unreadable {
                setting, ordinal, ..
            } => {
                let number = ordinal.0.saturating_add(1);
                match setting {
                    RootSetting::EnvFile => {
                        write!(f, "the root certificates {ENV_FILE} names cannot be read")
                    }
                    RootSetting::EnvDirs => {
                        write!(f, "directory #{number} in {ENV_DIR} cannot be read")
                    }
                    RootSetting::File => {
                        f.write_str("the given file of root certificates cannot be read")
                    }
                    RootSetting::Dirs => write!(
                        f,
                        "a given directory of root certificates cannot be read (#{number})"
                    ),
                }
            }
            Self::Limit(limit) => write!(f, "installed root load reached its {limit:?} limit"),
            Self::Required { setting, ordinal } => write!(
                f,
                "required root source {setting:?} at index {} had no usable roots",
                ordinal.0
            ),
            Self::Resolve(_) => f.write_str("cannot resolve root source paths"),
        }
    }
}

impl LoadStop {
    /// The I/O error behind it, if there is one.
    pub(in crate::roots) fn cause(&self) -> Option<&std::io::Error> {
        match self {
            Self::Resolve(source) | Self::Unreadable { source, .. } => Some(source),
            Self::Limit(_) | Self::Required { .. } => None,
        }
    }
}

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
#[derive(Clone)]
#[non_exhaustive]
pub struct Skipped {
    pub path: std::path::PathBuf,
    /// The position of the certificate in the file, counting from 0, or
    /// `None` when the whole file was left out.
    pub index: Option<PemIndex>,
    pub reason: SkipReason,
}

impl core::fmt::Debug for Skipped {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Skipped")
            .field("index", &self.index)
            .field("reason", &self.reason)
            .finish()
    }
}

/// Why something was left out of [`NativeRoots`]. Quotes nothing from the file.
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
    Refused(crate::StoreError),
}

impl core::fmt::Debug for SkipReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let cause: &dyn core::fmt::Debug = match self {
            Self::Io(cause) => &Shown::new(&**cause),
            Self::Pem(cause) => cause,
            Self::Refused(cause) => cause,
            _ => return f.write_str(self.name()),
        };
        f.debug_tuple(self.name()).field(cause).finish()
    }
}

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

impl core::error::Error for SkipReason
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Io(cause) => Some(&**cause),
            Self::Pem(cause) => Some(cause),
            Self::Refused(cause) => Some(cause),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for SkipReason {}

impl Skipped {
    /// Include the escaped path for a trusted destination.
    pub fn with_path(&self) -> impl core::fmt::Display + '_ {
        core::fmt::from_fn(move |f| write!(f, "{:?}: {self}", self.path))
    }
}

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

impl core::fmt::Display for Skipped {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.index {
            Some(i) => write!(f, "certificate #{i}: {}", self.reason),
            None => write!(f, "source: {}", self.reason),
        }
    }
}

/// Where a certificate was found.
#[derive(Clone, Copy)]
pub(super) enum Place {
    Bundle,
    Directory,
}

/// How a load under way is recorded. Nothing else counts.
impl NativeRoots {
    /// A file or directory was read, whatever is in it.
    pub(super) fn opened(&mut self, source: &Path) {
        self.sources.push(source.to_path_buf());
    }

    pub(super) fn admitted(&mut self, place: Place, admission: &Admission) {
        match place {
            Place::Bundle => self.summary.bundle += 1,
            Place::Directory => self.summary.directories += 1,
        }
        self.loaded += usize::from(*admission == Admission::Inserted);
    }

    pub(super) fn skip(&mut self, path: &Path, index: Option<PemIndex>, reason: SkipReason) {
        match reason {
            SkipReason::Io(_)
            | SkipReason::NotAFile
            | SkipReason::NoHashedFiles
            | SkipReason::TooLarge { .. } => self.summary.unreadable += 1,
            SkipReason::Refused(_) => self.summary.refused += 1,
            SkipReason::UnknownFormat | SkipReason::NoCertificate | SkipReason::Pem(_) => {
                self.summary.malformed += 1;
            }
        }
        if self.skipped.len() < crate::x509::limits::ROOT_LOAD_DETAILS {
            self.skipped.push(Skipped {
                path: path.to_path_buf(),
                index,
                reason,
            });
        }
    }

    /// The load is given up, and the store has nothing of it.
    pub(super) fn stop(&mut self, reason: LoadStop) {
        self.stopped = Some(reason);
    }

    /// Usable occurrences so far, committed or not. A certificate that the store had already
    /// is one as well.
    pub(super) fn usable(&self) -> usize {
        self.summary.bundle + self.summary.directories
    }

    #[cfg(all(test, feature = "system-trust", not(any(windows, target_os = "macos"))))]
    pub(crate) fn record_unreadable_files(&mut self, path: &Path, count: usize) {
        for _ in 0..count {
            self.skip(path, None, SkipReason::NotAFile);
        }
    }
}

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
            self.usable()
        } else {
            0
        }
    }
    /// Usable occurrences discarded on rollback.
    pub fn rolled_back(&self) -> usize {
        self.usable() - self.accepted()
    }
    pub fn stopped(&self) -> Option<&LoadStop> {
        self.stopped.as_ref()
    }
    pub fn summary(&self) -> crate::model::PkiRootLoad {
        crate::model::PkiRootLoad {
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

    /// Checks this load using the same rule as `RootCertStore::configured`.
    /// Returns newly inserted roots. A duplicate-only load succeeds with zero.
    /// The report remains available on either outcome.
    pub fn outcome(&self) -> Result<usize, RootsError> {
        let error = if let Some(reason) = &self.stopped {
            RootsError::Stopped {
                reason: reason.clone(),
                report: self.clone().into(),
            }
        } else if self.usable() != 0 {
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
