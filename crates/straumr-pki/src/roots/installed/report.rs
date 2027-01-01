//! What a load of installed roots did, and why it left out what it did.
//!
//! Both results of a load are here, with fields that nobody else can fill in: only
//! this module puts a reason and a report together.
use super::error::{InstalledRootsReason, LoadStop};
use crate::PemIndex;
use crate::model::PkiRootLoad;
use crate::pki::Admission;
use alloc::{sync::Arc, vec::Vec};
use std::path::{Path, PathBuf};
use straumr_base::Shown;
use straumr_crypto::der::PemError;

/// Zero-based source number within a root setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootSourceIndex(pub usize);

/// A load of installed roots that the store has now.
#[derive(Clone, Debug)]
pub struct NativeRoots {
    loaded: usize,
    report: RootLoadReport,
}

impl NativeRoots {
    /// Newly inserted roots. Zero if the store had all of them before.
    pub fn loaded(&self) -> usize {
        self.loaded
    }

    pub fn report(&self) -> &RootLoadReport {
        &self.report
    }

    pub fn into_report(self) -> RootLoadReport {
        self.report
    }
}

/// A failed capture or load of installed roots. The store is as it was.
///
/// A capture failure has an empty report. A load failure says which
/// setting named a source that cannot be read, and in no case what a setting is or where
/// anything lies. The paths that are known of are in the report.
#[derive(Clone)]
pub struct InstalledRootsError(Arc<Failed>);

struct Failed {
    reason: InstalledRootsReason,
    report: RootLoadReport,
}

impl InstalledRootsError {
    pub(super) fn before_load(stop: LoadStop) -> Self {
        Self(Arc::new(Failed {
            reason: InstalledRootsReason::Stopped(stop),
            report: Recorder::new().report,
        }))
    }

    pub fn reason(&self) -> &InstalledRootsReason {
        &self.0.reason
    }

    /// What the load found until it failed. The store got nothing of it.
    pub fn report(&self) -> &RootLoadReport {
        &self.0.report
    }
}

/// What a load of installed roots found, whether it succeeded or not. Which of the two it was is
/// said by who has the report: [`NativeRoots`] or [`InstalledRootsError`].
#[derive(Clone)]
pub struct RootLoadReport {
    /// Files and directories that were read, whether or not they held roots.
    sources: Vec<PathBuf>,
    summary: PkiRootLoad,
    /// First 64 failures in encounter order.
    skipped: Vec<Skipped>,
}

impl RootLoadReport {
    /// Files and directories read, including empty sources.
    pub fn sources(&self) -> &[PathBuf] {
        &self.sources
    }
    /// Counts by source and cause, including failures beyond the sample.
    pub fn summary(&self) -> PkiRootLoad {
        self.summary
    }
    /// Occurrences of usable certificates, with duplicates and those that the store had already.
    /// If the load failed, they were dropped.
    pub fn usable(&self) -> usize {
        self.summary.usable()
    }
    /// The first 64 failures in encounter order.
    pub fn skipped(&self) -> &[Skipped] {
        &self.skipped
    }
    /// Total number skipped, even when only a sample was kept.
    pub fn skipped_count(&self) -> usize {
        self.summary.skipped_count()
    }
}

impl core::fmt::Debug for RootLoadReport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RootLoadReport")
            .field("sources", &self.sources.len())
            .field("summary", &self.summary)
            .finish()
    }
}

/// A load under way. Nothing else counts, and nothing else decides what came of it.
pub(super) struct Recorder {
    loaded: usize,
    report: RootLoadReport,
    /// What to say if there turns out to be no usable root: the first read failure, or else the
    /// first reason of all. The sample may have no room left for it.
    unusable: Option<SkipReason>,
}

/// Where a certificate was found.
#[derive(Clone, Copy)]
pub(super) enum Place {
    Bundle,
    Directory,
}

impl Recorder {
    pub(super) fn new() -> Self {
        Self {
            loaded: 0,
            report: RootLoadReport {
                sources: Vec::new(),
                summary: PkiRootLoad::default(),
                skipped: Vec::new(),
            },
            unusable: None,
        }
    }

    /// A file or directory was read, whatever is in it.
    pub(super) fn opened(&mut self, source: &Path) {
        self.report.sources.push(source.to_path_buf());
    }

    pub(super) fn admitted(&mut self, place: Place, admission: &Admission) {
        match place {
            Place::Bundle => self.report.summary.bundle += 1,
            Place::Directory => self.report.summary.directories += 1,
        }
        self.loaded += usize::from(*admission == Admission::Inserted);
    }

    pub(super) fn skip(&mut self, path: &Path, index: Option<PemIndex>, reason: SkipReason) {
        let summary = &mut self.report.summary;
        match reason {
            SkipReason::Io(_)
            | SkipReason::NotAFile
            | SkipReason::NoHashedFiles
            | SkipReason::TooLarge { .. } => summary.unreadable += 1,
            SkipReason::Refused(_) => summary.refused += 1,
            SkipReason::UnknownFormat | SkipReason::NoCertificate | SkipReason::Pem(_) => {
                summary.malformed += 1;
            }
        }
        let better = match &self.unusable {
            None => true,
            Some(SkipReason::Io(_)) => false,
            Some(_) => matches!(reason, SkipReason::Io(_)),
        };
        if better {
            self.unusable = Some(reason.clone());
        }
        if self.report.skipped.len() < crate::roots::limits::ROOT_LOAD_DETAILS {
            self.report.skipped.push(Skipped {
                path: path.to_path_buf(),
                index,
                reason,
            });
        }
    }

    /// Usable occurrences so far. A certificate that the store had already is one as well.
    pub(super) fn usable(&self) -> usize {
        self.report.usable()
    }

    /// The only judgement of a load. `completion` is what came of going through its sources.
    /// The store gets the roots if this is `Ok`, and then alone.
    pub(super) fn finish(
        self,
        completion: Result<(), LoadStop>,
    ) -> Result<NativeRoots, InstalledRootsError> {
        let Self {
            loaded,
            report,
            unusable,
        } = self;
        let reason = match completion {
            Err(stop) => InstalledRootsReason::Stopped(stop),
            Ok(()) if report.usable() != 0 => return Ok(NativeRoots { loaded, report }),
            Ok(()) if report.sources.is_empty() && report.skipped_count() == 0 => {
                InstalledRootsReason::NotInstalled
            }
            Ok(()) => InstalledRootsReason::Unusable(unusable),
        };
        Err(InstalledRootsError(Arc::new(Failed { reason, report })))
    }
}

/// A file or a certificate in it that a load left out.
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

/// Why something was left out of a [`RootLoadReport`]. Quotes nothing from the file.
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

impl core::fmt::Display for Skipped {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.index {
            Some(i) => write!(f, "certificate #{i}: {}", self.reason),
            None => write!(f, "source: {}", self.reason),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_omits_root_paths() {
        let mut recorder = Recorder::new();
        let path = Path::new("private-user\nfile");
        recorder.opened(path);
        for _ in 0..1000 {
            recorder.skip(path, Some(PemIndex(4)), SkipReason::NotAFile);
        }
        let error = recorder.finish(Ok(())).unwrap_err();
        let (report, skip) = (error.report(), &error.report().skipped()[0]);
        let text = alloc::format!("{skip} {skip:?} {report:#?} {error:#?}");
        assert!(text.len() < 768 && !text.contains("private-user"), "{text}");
        let detail = alloc::format!("{}", skip.with_path());
        assert!(detail.contains("private-user") && !detail.contains('\n'));
    }
}
