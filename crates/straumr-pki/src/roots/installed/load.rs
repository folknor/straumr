//! Reads the sources of a plan into a copy of the store and publishes only a completed load.
use super::error::{InstalledRootsReason, LoadStop, RootLimit};
use super::plan::{RootPlan, RootSetting};
use super::report::{
    InstalledRootsError, NativeRoots, Place, Recorder, RootSourceIndex, SkipReason,
};
use crate::RootCertStore;
use crate::pki::Origin;
use crate::roots::limits::{
    HASHED_ROOT_BYTES, ROOT_BUNDLE_BYTES, ROOT_LOAD_BYTES, ROOT_LOAD_CERTIFICATES,
    ROOT_LOAD_ENTRIES,
};
use crate::x509::bundle::Candidates;
use alloc::{borrow::Cow, sync::Arc, vec::Vec};
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
};
use straumr_base::shortage::exhausted;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootRequirement {
    /// One usable certificate anywhere in the selection suffices.
    Aggregate,
    /// Also require one from each explicitly named file and directory.
    EachNamed,
}

impl RootPlan {
    /// Load the installed roots into a store, from files and hash directories.
    /// It takes a usable certificate anywhere in the selection. One that the store has already
    /// is enough. If this fails, the store is as it was.
    ///
    /// What was not chosen is looked for in the known places of Linux, the BSDs and macOS:
    ///
    /// 1. the bundle: the file that was named, or else the first of the known
    ///    ones that can be read;
    /// 2. the hashed certificate directories that were named, or else the
    ///    known ones. Only files named like `c_rehash` names them
    ///    (`5ad8a5d6.0`) count, so the bundle that usually sits in the same
    ///    directory is not read twice.
    ///
    /// Bundles must be regular files of at most 16 MiB and hashed files
    /// regular files of at most 1 MiB.
    /// A shortage of descriptors, buffers or memory stops the whole load, even
    /// at a usual location or a single file in a directory. Otherwise the
    /// following rules apply.
    ///
    /// A certificate found twice is added once. A file that cannot be read
    /// and each occurrence of a certificate that does not parse or is refused
    /// as an anchor are skipped. The report counts all and lists the first 64. A missing PEM footer
    /// does not hide the next block, as
    /// [`pem_blocks`](straumr_crypto::der::pem_blocks) has it. A bundle or directory that was
    /// named and cannot be read ends the load. One that skipped something or
    /// was ended is also an event of `straumr-diagnostics`.
    ///
    /// Whatever the file, it counts as a bundle: a root that Mozilla trusts only for some
    /// names is limited to those here too, though the files do not say so.
    /// [`add_der`](RootCertStore::add_der) trusts it without.
    ///
    /// On macOS this reads the bundle file the system ships, not the trust
    /// settings of the keychains: roots an administrator added to or removed
    /// from the keychain are not seen.
    ///
    /// Windows, like any system but Unix, has no known locations, so only what
    /// was named is read. Its certificate store is left alone: a list of the roots in it
    /// would lack those Windows fetches on demand, and would lose what else it
    /// knows about them, such as which certificates below them it distrusts.
    /// `SystemTrust` asks Windows itself.
    pub fn load(&self, store: &mut RootCertStore) -> Result<NativeRoots, InstalledRootsError> {
        self.load_with(store, RootRequirement::Aggregate)
    }

    /// Load this selection into a store as [`load`](Self::load) does.
    pub fn load_with(
        &self,
        store: &mut RootCertStore,
        requirement: RootRequirement,
    ) -> Result<NativeRoots, InstalledRootsError> {
        run(store, self, requirement, Budget::default(), open_root)
    }

    /// [`load`](Self::load), where a system without any place to look has nothing to add
    /// and nothing missing. That is decided by the sources, not by what was
    /// read: places that turn out empty are a broken installation.
    #[cfg(any(feature = "native-roots", test))]
    pub(in crate::roots) fn load_if_expected(
        &self,
        store: &mut RootCertStore,
    ) -> Result<(), InstalledRootsError> {
        if self.files().is_empty() && self.directories().is_empty() {
            return Ok(());
        }
        self.load(store).map(|_| ())
    }
}

/// What a whole load may still use.
#[derive(Clone, Copy)]
pub(super) struct Budget {
    pub(super) entries: usize,
    pub(super) bytes: u64,
    pub(super) certificates: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            entries: ROOT_LOAD_ENTRIES,
            bytes: ROOT_LOAD_BYTES,
            certificates: ROOT_LOAD_CERTIFICATES,
        }
    }
}

impl Budget {
    fn take_entries(&mut self, count: usize) -> Result<(), LoadStop> {
        self.entries = self
            .entries
            .checked_sub(count)
            .ok_or(LoadStop::Limit(RootLimit::Entries))?;
        Ok(())
    }

    fn take_bytes(&mut self, count: u64) -> Result<(), LoadStop> {
        self.bytes = self
            .bytes
            .checked_sub(count)
            .ok_or(LoadStop::Limit(RootLimit::Bytes))?;
        Ok(())
    }

    fn take_certificate(&mut self) -> Result<(), LoadStop> {
        self.certificates = self
            .certificates
            .checked_sub(1)
            .ok_or(LoadStop::Limit(RootLimit::Certificates))?;
        Ok(())
    }
}

pub(super) fn run(
    store: &mut RootCertStore,
    plan: &RootPlan,
    requirement: RootRequirement,
    left: Budget,
    open: impl FnMut(&Path) -> std::io::Result<std::fs::File>,
) -> Result<NativeRoots, InstalledRootsError> {
    let mut load = Load {
        staged: store.clone(),
        recorder: Recorder::new(),
        requirement,
        left,
        open,
    };
    let completion = load.sources(plan);
    let result = load.recorder.finish(completion);
    if result.is_ok() {
        *store = load.staged;
    }
    let (report, aborted) = match &result {
        Ok(roots) => (roots.report(), false),
        Err(error) => (
            error.report(),
            matches!(error.reason(), InstalledRootsReason::Stopped(_)),
        ),
    };
    notify(report, aborted);
    result
}

fn notify(report: &super::RootLoadReport, aborted: bool) {
    if aborted || report.skipped_count() != 0 {
        straumr_diagnostics::report!(crate::telemetry::Event::PkiInstalledRootsSkipped {
            load: report.summary(),
            aborted
        });
    }
}

impl InstalledRootsError {
    pub(super) fn resolution(error: std::io::Error) -> Self {
        let failure = Self::before_load(resolve_error(error));
        notify(failure.report(), true);
        failure
    }
}

/// Why a file or a directory gave nothing.
pub(super) enum Failure {
    /// It is left out by itself.
    Entry(SkipReason),
    /// Ends the load once we know which source was being read.
    Exhausted(Arc<std::io::Error>),
    /// It ends the load.
    Stop(LoadStop),
}
impl From<std::io::Error> for Failure {
    fn from(error: std::io::Error) -> Self {
        if exhausted(&error) {
            Self::Exhausted(Arc::new(error))
        } else {
            Self::Entry(SkipReason::Io(Arc::new(error)))
        }
    }
}

impl Failure {
    /// Count a shortage even if the sample is full. Ordinary failures still
    /// depend on whether this was a source or a file in a directory.
    fn at(
        self,
        recorder: &mut Recorder,
        path: &Path,
        named: Named,
    ) -> Result<SkipReason, LoadStop> {
        match self {
            Self::Entry(reason) => Ok(reason),
            Self::Stop(stop) => Err(stop),
            Self::Exhausted(source) => {
                recorder.skip(path, None, SkipReason::Io(Arc::clone(&source)));
                Err(LoadStop::Exhausted { named, source })
            }
        }
    }
}

pub(super) fn resolve_error(error: std::io::Error) -> LoadStop {
    let source = Arc::new(error);
    if exhausted(&source) {
        LoadStop::Exhausted {
            named: None,
            source,
        }
    } else {
        LoadStop::Resolve(source)
    }
}

impl From<LoadStop> for Failure {
    fn from(reason: LoadStop) -> Self {
        Self::Stop(reason)
    }
}

/// The setting that named a source and the number of the source in it.
type Named = Option<(RootSetting, RootSourceIndex)>;

/// One load under way.
struct Load<F> {
    open: F,
    staged: RootCertStore,
    recorder: Recorder,
    requirement: RootRequirement,
    left: Budget,
}

impl<F: FnMut(&Path) -> std::io::Result<std::fs::File>> Load<F> {
    fn sources(&mut self, plan: &RootPlan) -> Result<(), LoadStop> {
        self.left
            .take_entries(plan.files().len().saturating_add(plan.directories().len()))?;
        let named = plan.file_setting().map(|s| (s, RootSourceIndex(0)));
        for path in plan.files() {
            match read(path, ROOT_BUNDLE_BYTES, &mut self.left, &mut self.open) {
                Ok(bytes) => {
                    let before = self.recorder.usable();
                    self.recorder.opened(path);
                    self.decode(Place::Bundle, path, &bytes)?;
                    self.require(named, before)?;
                    break;
                }
                Err(failure) => self.unavailable(path, named, failure)?,
            }
        }
        for (ordinal, dir) in plan.directories().iter().enumerate() {
            let named = plan
                .directory_setting()
                .map(|s| (s, RootSourceIndex(ordinal)));
            match hashed_files(dir, &mut self.left) {
                Ok(files) => self.directory(dir, named, files)?,
                Err(failure) => self.unavailable(dir, named, failure)?,
            }
        }
        Ok(())
    }

    fn directory(&mut self, dir: &Path, named: Named, files: Vec<PathBuf>) -> Result<(), LoadStop> {
        let before = self.recorder.usable();
        self.recorder.opened(dir);
        if named.is_some() && files.is_empty() {
            self.recorder.skip(dir, None, SkipReason::NoHashedFiles);
        }
        for path in files {
            match read(&path, HASHED_ROOT_BYTES, &mut self.left, &mut self.open) {
                Ok(bytes) => self.decode(Place::Directory, &path, &bytes)?,
                Err(failure) => {
                    let reason = failure.at(&mut self.recorder, &path, named)?;
                    self.recorder.skip(&path, None, reason);
                }
            }
        }
        self.require(named, before)
    }

    /// A source that cannot be read ends the load if it was named. A usual place need not
    /// exist, but if it does and cannot be read, that is reported.
    fn unavailable(&mut self, path: &Path, named: Named, failure: Failure) -> Result<(), LoadStop> {
        let reason = failure.at(&mut self.recorder, path, named)?;
        let Some((setting, ordinal)) = named else {
            if !matches!(&reason, SkipReason::Io(e) if e.kind() == ErrorKind::NotFound) {
                self.recorder.skip(path, None, reason);
            }
            return Ok(());
        };
        let source = match &reason {
            SkipReason::Io(e) => Arc::clone(e),
            other => Arc::new(std::io::Error::new(ErrorKind::InvalidData, other.clone())),
        };
        self.recorder.skip(path, None, reason);
        Err(LoadStop::Unreadable {
            setting,
            ordinal,
            source,
        })
    }

    /// Whether a source that was named has done its part. `before` is how many occurrences
    /// were usable without it. One that the store had already counts.
    fn require(&self, named: Named, before: usize) -> Result<(), LoadStop> {
        match named {
            Some((setting, ordinal))
                if self.requirement == RootRequirement::EachNamed
                    && self.recorder.usable() == before =>
            {
                Err(LoadStop::Required { setting, ordinal })
            }
            _ => Ok(()),
        }
    }

    fn decode(&mut self, place: Place, path: &Path, bytes: &[u8]) -> Result<(), LoadStop> {
        decode(
            &mut self.staged,
            &mut self.recorder,
            &mut self.left,
            place,
            path,
            bytes,
        )
    }
}

/// Every PEM certificate in a file, or the file as one DER certificate.
pub(super) fn decode(
    store: &mut RootCertStore,
    recorder: &mut Recorder,
    left: &mut Budget,
    place: Place,
    path: &Path,
    bytes: &[u8],
) -> Result<(), LoadStop> {
    let mut add =
        |recorder: &mut Recorder, index, der: Result<&[u8], SkipReason>| -> Result<(), LoadStop> {
            left.take_certificate()?;
            match der.and_then(|der| {
                store
                    .admit(der, Origin::Bundle)
                    .map_err(SkipReason::Refused)
            }) {
                Ok(admission) => recorder.admitted(place, &admission),
                Err(reason) => recorder.skip(path, index, reason),
            }
            Ok(())
        };
    if is_der(bytes) {
        return add(recorder, None, Ok(bytes));
    }
    let text = alloc::string::String::from_utf8_lossy(bytes);
    let mut blocks = Candidates::certificates(&text);
    for (index, block) in blocks.by_ref() {
        let der = block.decode_as(straumr_crypto::der::PemLabel::Certificate);
        add(
            recorder,
            Some(index),
            der.as_deref().map_err(|err| SkipReason::Pem(*err)),
        )?;
    }
    if blocks.absence().is_some() {
        recorder.skip(
            path,
            None,
            match text {
                Cow::Borrowed(_) => SkipReason::NoCertificate,
                Cow::Owned(_) => SkipReason::UnknownFormat,
            },
        );
    }
    Ok(())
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

/// The files in a directory with names of `c_rehash`, sorted. Every entry counts against the
/// budget, whatever its name.
fn hashed_files(dir: &Path, left: &mut Budget) -> Result<Vec<PathBuf>, Failure> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        left.take_entries(1)?;
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(hashed) {
            files.push(entry.path());
        }
    }
    files.sort();
    Ok(files)
}

/// `c_rehash` names: eight hex digits, a dot, a decimal counter. An `r`
/// after the dot names a CRL, which is no root.
pub(super) fn hashed(name: &str) -> bool {
    let Some((hash, n)) = name.split_once('.') else {
        return false;
    };
    hash.len() == 8
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
        && !n.is_empty()
        && n.bytes().all(|b| b.is_ascii_digit())
}

pub(super) fn open_root(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Hash directories normally use symlinks. Follow them, but never
        // wait for a FIFO writer if the target changes before open.
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed());
    }
    options.open(path)
}

/// Bound reads even if a file grows after the metadata check.
pub(super) fn read(
    path: &Path,
    limit: u64,
    left: &mut Budget,
    open: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
) -> Result<Vec<u8>, Failure> {
    use std::io::Read;
    if !std::fs::metadata(path)?.is_file() {
        return Err(Failure::Entry(SkipReason::NotAFile));
    }
    let file = open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Failure::Entry(SkipReason::NotAFile));
    }
    if metadata.len() > limit {
        return Err(Failure::Entry(SkipReason::TooLarge {
            limit,
            observed: metadata.len(),
        }));
    }
    if metadata.len() > left.bytes {
        return Err(LoadStop::Limit(RootLimit::Bytes).into());
    }
    let mut bytes = Vec::new();
    let result = file.take(limit.min(left.bytes) + 1).read_to_end(&mut bytes);
    // What was read counts, also if the rest could not be.
    left.take_bytes(bytes.len() as u64)?;
    result?;
    if bytes.len() as u64 > limit {
        return Err(Failure::Entry(SkipReason::TooLarge {
            limit,
            observed: bytes.len() as u64,
        }));
    }
    Ok(bytes)
}
