//! Transfer options, checkpoint bindings and publication receipts.
use super::ledger::CreationCell;
use crate::client::{Error, Result};
use crate::model::{AttrPatch, Mode, RemotePath};
use crate::proto::Status;
use std::sync::Arc;
mod download;
pub(crate) mod upload;

/// How [`download_with`](crate::Sftp::download_with) decides where the file
/// ends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Length {
    /// At the size the file has when it is opened. Falls back to
    /// [`Length::UntilEof`] if the server does not state a size.
    #[default]
    Stat,
    /// Where the server reports the end. For files whose stated size means
    /// nothing, such as those in `/proc`. A server can refuse to open those, as
    /// that of OpenSSH does on Linux by default from 10.7 on.
    UntilEof,
}

/// Which changes a download accepts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ChangePolicy {
    /// Check saved attributes on resume and compare again after a sized download.
    #[default]
    Verify,
    /// Skip attribute comparisons and accept early EOF. A stated end used by
    /// [`Length::Stat`] must still cover the resumed prefix.
    Allow,
}

/// Options for a download.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DownloadOptions {
    /// Where the file ends.
    pub length: Length,
    /// Fail if the file is larger than this, counted from its first byte.
    pub max_size: Option<crate::model::ByteCount>,
    /// Whether to check for changes during transfer and on resume.
    pub changes: ChangePolicy,
}

/// What one answer of the server says of a file, of which it can leave out either.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// The size in bytes.
    pub size: Option<crate::model::ByteCount>,
    /// The last modification time in whole Unix seconds.
    pub mtime: Option<crate::model::UnixSeconds>,
}

/// What the server answered when a transfer asked for the attributes of its open file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileEvidence {
    /// The server supplied attributes, possibly omitting either field.
    Reported(Snapshot),
    /// The server explicitly declined FSTAT.
    Unsupported(Status),
    /// The server returned a generic failure for FSTAT.
    Failed(Status),
}

/// A transfer that is complete.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Transferred {
    /// Where the transfer ended, counted from the first byte of the file. After a resume that
    /// is more than what this call has moved.
    pub end: crate::model::Offset,
    /// Of a download, what the server said of the file before the first byte was asked for. Of
    /// an upload, what it said after the last one was written.
    ///
    /// Without a size a download went on to where the server reported the end, and nobody has
    /// verified the length of an upload.
    pub evidence: FileEvidence,
}

/// The permissions of an uploaded file.
///
/// An attempt that resumes opens the file that is there, and that open asks for
/// none. Any other can create the file again.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UploadMode {
    /// The server decides for a new file. Nothing is asked for.
    #[default]
    ServerDefault,
    /// The bits to create a new file with. The server's umask applies, or the
    /// default ACL of the directory. No change is asked for if the file exists.
    ///
    /// A new file has them from the start. Without write permission for its owner, a file
    /// whose upload was cut off can usually not be opened again to resume, nor to
    /// start over.
    OnCreate(Mode),
    /// Set these bits at the end, past the umask and whether or not the file
    /// existed.
    ///
    /// They are asked for once all data is written and the size, if the server
    /// states one, is right. Until then no change is asked for if the file
    /// existed, and a new one is created with `0600`, to which the umask applies.
    /// If the upload is cut off and the file stays, it stays like that. One that fails later, in
    /// the answer to this request, the flush or the close, can leave a file with
    /// the final bits, which can usually not be resumed if its owner may not write
    /// to it.
    ///
    /// The server has to confirm the request. Whether it dropped some of the bits,
    /// as a system may do with set-group-ID, is not checked.
    Exact(Mode),
}

impl UploadMode {
    /// What to ask for with an open that can create the file.
    pub(crate) fn creation_attrs(self) -> AttrPatch {
        match self {
            Self::ServerDefault => AttrPatch::default(),
            Self::OnCreate(mode) => AttrPatch::with_permissions(mode),
            Self::Exact(_) => AttrPatch::with_permissions(Mode::new(0o600)),
        }
    }

    /// What to set on the complete file.
    pub(crate) fn final_attrs(self) -> Option<AttrPatch> {
        match self {
            Self::ServerDefault | Self::OnCreate(_) => None,
            Self::Exact(mode) => Some(AttrPatch::with_permissions(mode)),
        }
    }
}

/// What to do when the target exists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Overwrite {
    /// Truncate on direct open or replace by POSIX rename.
    #[default]
    Replace,
    /// Require exclusive creation or request a non-replacing rename.
    Exclusive,
}

/// How far to flush a completed upload.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Durability {
    /// Rely on close.
    #[default]
    Close,
    /// Require the server's fsync extension.
    Fsync,
}

/// Evidence that an exclusive upload may resume in the existing file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Provenance {
    /// No evidence of creation.
    #[default]
    Unknown,
    /// This upload created the file and may truncate it on resume.
    MadeByThisUpload,
}

/// Options for an upload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UploadOptions {
    /// The permissions of the file.
    pub mode: UploadMode,
    /// How to handle an existing target.
    ///
    /// With `Overwrite::Exclusive` a direct upload requires a new file, and fails if there
    /// is one, unless it resumes the upload that made it. An atomic one asks the
    /// server for a rename that refuses, which can be a weaker promise: see
    /// [`upload_atomic`](crate::Sftp::upload_atomic).
    pub overwrite: Overwrite,
    /// With `Durability::Fsync` flush the file to storage before close. Fails
    /// with [`Error::Unsupported`] if the extension is missing or incompatible.
    /// A refusal of the advertised request returns [`Error::Status`]. This does not flush
    /// the directory that holds the name.
    pub durability: Durability,
}

/// How far a download has come.
///
/// Keep it to resume: give the same value again, with the sink positioned at
/// [`offset`](Self::offset). It is advanced as the sink accepts bytes, so it stays right when
/// an operation times out or its future is dropped. A sink that accepts bytes
/// before it writes them has to be flushed before that means the file has them.
///
/// With [`ChangePolicy::Verify`], resuming at a nonzero offset requires the
/// server to report matching values for any saved size and modification time.
/// At offset zero the new opening snapshot replaces the saved one.
/// Matching attributes do not establish identity. Modification times count whole
/// seconds and can be set. The caller must know that the remote file, on the
/// same server and account, is the same version.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DownloadCheckpoint(Option<DownloadState>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DownloadState {
    path: RemotePath,
    offset: crate::model::Offset,
    snapshot: Snapshot,
}

impl DownloadCheckpoint {
    /// Restore a saved checkpoint. The caller vouches for the delivered bytes
    /// and the original remote attributes.
    ///
    /// The delivered position and reported length have different types.
    /// ```compile_fail,E0308
    /// use straumr_sftp::{ByteCount, DownloadCheckpoint, RemotePath};
    /// let path = RemotePath::new("/source").unwrap();
    /// DownloadCheckpoint::resume(path, ByteCount::new(7), None, None);
    /// ```
    pub fn resume(
        path: RemotePath,
        offset: crate::model::Offset,
        size: Option<crate::model::ByteCount>,
        mtime: Option<crate::model::UnixSeconds>,
    ) -> Self {
        Self(Some(DownloadState {
            path,
            offset,
            snapshot: Snapshot { size, mtime },
        }))
    }

    /// The remote path. Unset until the first attempt.
    pub fn path(&self) -> Option<&RemotePath> {
        self.0.as_ref().map(|state| &state.path)
    }

    /// Bytes delivered to the sink.
    pub fn offset(&self) -> crate::model::Offset {
        self.0
            .as_ref()
            .map(|state| state.offset)
            .unwrap_or_default()
    }

    /// Saved file size, if reported. An attempt at offset zero refreshes it.
    pub fn size(&self) -> Option<crate::model::ByteCount> {
        self.0.as_ref()?.snapshot.size
    }

    /// Saved modification time in Unix seconds, refreshed at offset zero.
    pub fn mtime(&self) -> Option<crate::model::UnixSeconds> {
        self.0.as_ref()?.snapshot.mtime
    }

    pub(super) fn bind(&mut self, path: &RemotePath) -> Result<&mut DownloadState> {
        let state = self.0.get_or_insert_with(|| DownloadState {
            path: path.clone(),
            offset: crate::model::Offset::default(),
            snapshot: Snapshot::default(),
        });
        if &state.path != path {
            return Err(Error::CheckpointMismatch);
        }
        Ok(state)
    }
}

/// How far an upload has come.
///
/// [`offset`](Self::offset) covers only an unbroken run of writes that the
/// server has acknowledged. Acknowledged does not mean stored durably.
///
/// Keep it to resume: give the same value again, with the source positioned
/// at the offset. The remote file is first cut back to it. The caller must
/// know that the source is unchanged, that nobody else writes the remote file
/// or puts another in its place, and, after a lost connection, that the server
/// is done with the old one.
///
/// It is bound to one path and one [`UploadOptions::overwrite`] by the first
/// upload that begins. One that is refused before that, since the server lacks what
/// the options ask for or the local file cannot be opened, leaves it as it is.
/// Anything else is [`Error::CheckpointMismatch`] until it is reset. It does not
/// hold the permissions: a later attempt with another [`UploadMode`] changes only
/// what that attempt asks for.
///
/// An exclusive upload knows the file it made, even if the server's answer came
/// after the call was dropped: the session tells every clone of the checkpoint
/// when it reads the answer, which its next operation does. As long as nobody
/// has said that the file was made, each attempt asks for a new one, and fails
/// if there is one. Clones made before the first admitted exclusive open
/// remain independent. Later clones share evidence from subsequent opens
/// too, until the checkpoint is reset.
///
/// [`Error::Changed`] and [`Error::SizeMismatch`] reset it to a new one. Both are
/// signs that somebody else writes the file or has put another in its place, so
/// what was known of it no longer counts, and neither does [`provenance`](Self::provenance).
/// An exclusive upload that goes on with the reset checkpoint is then refused as
/// long as a file is there. Of an exclusive one the error itself says that it had
/// made the file, on the server's word or on the one given to
/// [`resume`](Self::resume). Whether that file is still the one at the path is for
/// the caller to find out. If it is, remove it, or go on in it with
/// `UploadCheckpoint::resume(path, Offset::default(), Provenance::MadeByThisUpload)`, which empties it first. A clone from
/// before the reset is not reset, and must not be used.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UploadCheckpoint(Option<UploadState>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct UploadState {
    path: RemotePath,
    offset: crate::model::Offset,
    binding: Binding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Binding {
    Restored(Provenance),
    Replace(Provenance),
    VouchedExclusive,
    Exclusive(Witness),
}

/// Clones share evidence only after an exclusive open has been admitted.
#[derive(Debug, Clone, Default)]
pub(super) struct Witness(Option<CreationCell>);

impl Witness {
    pub(super) fn cell(&self) -> CreationCell {
        self.0.clone().unwrap_or_default()
    }
    pub(super) fn asked(&mut self, cell: CreationCell) {
        self.0 = Some(cell);
    }
}

impl PartialEq for Witness {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}
impl Eq for Witness {}

enum StartUpload<'a> {
    Resume,
    Exclusive(&'a mut Witness),
    Truncate,
}

impl UploadState {
    fn provenance(&self) -> Provenance {
        match &self.binding {
            Binding::Restored(value) | Binding::Replace(value) => *value,
            Binding::VouchedExclusive => Provenance::MadeByThisUpload,
            Binding::Exclusive(witness) => match &witness.0 {
                Some(cell) if cell.get().is_some() => Provenance::MadeByThisUpload,
                _ => Provenance::Unknown,
            },
        }
    }

    fn start(&mut self) -> StartUpload<'_> {
        let provenance = self.provenance();
        match &mut self.binding {
            Binding::Restored(_) => unreachable!("bound before starting"),
            Binding::Exclusive(witness) if provenance == Provenance::Unknown => {
                StartUpload::Exclusive(witness)
            }
            Binding::Replace(_) if self.offset.get() == 0 => StartUpload::Truncate,
            Binding::Replace(_) | Binding::Exclusive(_) | Binding::VouchedExclusive => {
                StartUpload::Resume
            }
        }
    }
}

impl UploadCheckpoint {
    /// A checkpoint from numbers that were kept elsewhere. That `offset` bytes
    /// are in the file at `path`, and with `Provenance::MadeByThisUpload` that an exclusive upload
    /// made it, is then the caller's word. An exclusive upload with a nonzero
    /// offset requires that evidence, or it fails with [`Error::CheckpointMismatch`].
    ///
    /// A flag cannot grant permission to truncate the existing file.
    /// ```compile_fail,E0308
    /// use straumr_sftp::{Offset, RemotePath, UploadCheckpoint};
    /// let path = RemotePath::new("/target").unwrap();
    /// UploadCheckpoint::resume(path, Offset::new(0), true);
    /// ```
    pub fn resume(path: RemotePath, offset: crate::model::Offset, provenance: Provenance) -> Self {
        Self(Some(UploadState {
            path,
            offset,
            binding: Binding::Restored(provenance),
        }))
    }

    /// The remote path. Unset until the first attempt.
    pub fn path(&self) -> Option<&RemotePath> {
        self.0.as_ref().map(|state| &state.path)
    }

    /// Bytes the server has acknowledged.
    pub fn offset(&self) -> crate::model::Offset {
        self.0
            .as_ref()
            .map(|state| state.offset)
            .unwrap_or_default()
    }

    /// Creation evidence can arrive even after a cancelled attempt, when
    /// the session receives the answer to the exclusive open.
    pub fn provenance(&self) -> Provenance {
        self.0
            .as_ref()
            .map(UploadState::provenance)
            .unwrap_or_default()
    }

    pub(super) fn check_binding(&self, path: &RemotePath, overwrite: Overwrite) -> Result<()> {
        let Some(state) = &self.0 else { return Ok(()) };
        let compatible = match state.binding {
            Binding::Restored(_) => true,
            Binding::Replace(_) => overwrite == Overwrite::Replace,
            Binding::Exclusive(_) | Binding::VouchedExclusive => overwrite == Overwrite::Exclusive,
        };
        if &state.path != path
            || !compatible
            || (overwrite == Overwrite::Exclusive
                && state.offset.get() != 0
                && state.provenance() == Provenance::Unknown)
        {
            return Err(Error::CheckpointMismatch);
        }
        Ok(())
    }

    pub(super) fn bind(
        &mut self,
        path: &RemotePath,
        overwrite: Overwrite,
    ) -> Result<&mut UploadState> {
        self.check_binding(path, overwrite)?;
        let state = self.0.get_or_insert_with(|| UploadState {
            path: path.clone(),
            offset: crate::model::Offset::default(),
            binding: Binding::Restored(Provenance::Unknown),
        });
        if let Binding::Restored(provenance) = state.binding {
            state.binding = match (overwrite, provenance) {
                (Overwrite::Replace, value) => Binding::Replace(value),
                (Overwrite::Exclusive, Provenance::Unknown) => {
                    Binding::Exclusive(Witness::default())
                }
                (Overwrite::Exclusive, Provenance::MadeByThisUpload) => Binding::VouchedExclusive,
            };
        }
        Ok(state)
    }
}

/// What is known about the target of an atomic upload that did not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Publication {
    /// The target has the new contents.
    Published,
    /// The rename was never sent, or the server reported that it failed and
    /// nothing has contradicted that.
    NotPublished,
    /// The server has not answered the rename, or never will. Or it reported that
    /// the rename failed, but then that there is no temporary file to remove.
    Unknown,
}

/// What is known about a temporary file left by an atomic upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leftover {
    /// There is none.
    None,
    /// The server confirmed creation and no removal or publication is known
    /// to have succeeded. This includes a file still awaiting cleanup.
    Present,
    /// It may or may not exist.
    Unknown,
}

/// The record of an atomic upload that failed or whose future was dropped.
///
/// After a dropped future it says what is known so far, and all of it can still
/// change, [`Publication::NotPublished`] included. It is final once a later call
/// that asks the server something, such as `stat`, has returned, or the session has
/// ended. A call that fails before that, over a local file for example, settles
/// nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InterruptedUpload {
    /// Opening change number, unique within this session even if a name recurs.
    pub id: crate::model::ChangeId,
    /// The path that was to be replaced.
    pub path: RemotePath,
    /// The temporary name next to it.
    pub temporary: RemotePath,
    pub(crate) result: AtomicResult,
}

/// What preceded the attempt to remove the temporary file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rename {
    Unsent,
    Refused,
}

/// Only removal can have a cleanup receipt. Derive both names' states from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AtomicResult {
    Opening,
    OpenFailed,
    Owned,
    Published,
    Committing,
    Removing,
    Removal(Rename, crate::client::ledger::Fate),
}

impl InterruptedUpload {
    /// The state of the target.
    pub fn publication(&self) -> Publication {
        use AtomicResult::*;
        match &self.result {
            Published => Publication::Published,
            Committing => Publication::Unknown,
            // An absent source after a refused rename can mean a lost success.
            Removal(Rename::Refused, crate::client::ledger::Fate::Refused(code, _))
                if code.means_absent() =>
            {
                Publication::Unknown
            }
            _ => Publication::NotPublished,
        }
    }

    /// The state of the temporary name.
    pub fn leftover(&self) -> Leftover {
        use crate::client::ledger::Fate;
        use AtomicResult::*;
        match &self.result {
            Published | OpenFailed | Removal(_, Fate::Done) => Leftover::None,
            Removal(_, Fate::Refused(code, _)) if code.means_absent() => Leftover::None,
            Owned | Removal(_, Fate::NotSent | Fate::Refused(..)) => Leftover::Present,
            Opening | Removing | Committing | Removal(_, Fate::Unknown) => Leftover::Unknown,
        }
    }

    /// Recorded removal outcome, including an unanswered request when
    /// the session ended.
    pub fn cleanup(&self) -> Option<crate::client::Outcome> {
        if let AtomicResult::Removal(_, fate) = &self.result {
            Some(fate.clone().into_outcome(None))
        } else {
            None
        }
    }

    pub(crate) fn cleanup_bytes(&self) -> usize {
        match &self.result {
            AtomicResult::Removal(_, crate::client::ledger::Fate::Refused(_, message)) => {
                message.as_bytes().len()
            }
            _ => 0,
        }
    }

    /// Either published or undone, without a temporary file left over.
    pub(crate) fn is_settled(&self) -> bool {
        self.publication() != Publication::Unknown && self.leftover() == Leftover::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_attempts_share_one_witness_until_reset() {
        let mut checkpoint = UploadCheckpoint::default();
        let before = checkpoint.clone();
        let path = RemotePath::new("/file").unwrap();
        let attempt = |checkpoint: &mut UploadCheckpoint| {
            let state = checkpoint.bind(&path, Overwrite::Exclusive).unwrap();
            let StartUpload::Exclusive(witness) = state.start() else {
                panic!("expected exclusive open")
            };
            let cell = witness.cell();
            witness.asked(Arc::clone(&cell));
            cell
        };
        let first = attempt(&mut checkpoint);
        let bound = checkpoint.clone();
        for _ in 0..2048 {
            let next = attempt(&mut checkpoint);
            assert!(Arc::ptr_eq(&first, &next));
        }
        assert_eq!(bound, checkpoint);
        checkpoint = UploadCheckpoint::default();
        first.set(()).unwrap();
        assert_eq!(bound.provenance(), Provenance::MadeByThisUpload);
        assert_eq!(before.provenance(), Provenance::Unknown);
        assert_eq!(checkpoint.provenance(), Provenance::Unknown);
        assert_eq!(before, checkpoint);
    }

    #[test]
    fn cleanup_determines_both_names() {
        use crate::client::Outcome;
        use crate::client::ledger::Fate;
        use crate::proto::StatusCode;
        use crate::text::ForeignText;
        use Leftover as L;
        use Publication as P;
        let refused = |code| Fate::Refused(code, ForeignText::default());
        for rename in [Rename::Unsent, Rename::Refused] {
            let absent = match rename {
                Rename::Unsent => P::NotPublished,
                Rename::Refused => P::Unknown,
            };
            for (fate, publication, leftover) in [
                (Fate::Done, P::NotPublished, L::None),
                (Fate::NotSent, P::NotPublished, L::Present),
                (Fate::Unknown, P::NotPublished, L::Unknown),
                (refused(StatusCode::NoSuchFile), absent, L::None),
                (
                    refused(StatusCode::PermissionDenied),
                    P::NotPublished,
                    L::Present,
                ),
            ] {
                let report = InterruptedUpload {
                    id: crate::model::ChangeId::default(),
                    path: RemotePath::new("/target").unwrap(),
                    temporary: RemotePath::new("/temporary").unwrap(),
                    result: AtomicResult::Removal(rename, fate.clone()),
                };
                assert_eq!(report.publication(), publication);
                assert_eq!(report.leftover(), leftover);
                assert_eq!(report.cleanup(), Some(fate.into_outcome(None)));
                assert!(!matches!(report.cleanup(), Some(Outcome::Stopped)));
            }
        }
    }
}
