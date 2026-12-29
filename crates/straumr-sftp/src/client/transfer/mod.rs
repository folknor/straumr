//! Transfer options, checkpoint bindings and publication receipts.
use crate::change::CreationCell;
use crate::{AttrPatch, Error, Mode, RemotePath, Result};
use std::sync::Arc;
mod download;
mod upload;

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
    /// Skip comparisons and accept early EOF.
    Allow,
}

/// Options for a download.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DownloadOptions {
    /// Where the file ends.
    pub length: Length,
    /// Fail if the file is larger than this, counted from its first byte.
    pub max_size: Option<u64>,
    /// Whether to check for changes during transfer and on resume.
    pub changes: ChangePolicy,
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

/// Options for an upload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UploadOptions {
    /// The permissions of the file.
    pub mode: UploadMode,
    /// Do not replace a file that exists.
    ///
    /// A direct upload creates the file with an exclusive open, and fails if there
    /// is one, unless it resumes the upload that made it. An atomic one asks the
    /// server for a rename that refuses, which can be a weaker promise: see
    /// [`upload_atomic`](crate::Sftp::upload_atomic).
    pub exclusive: bool,
    /// Ask the server to flush the file to storage before it is closed. Fails
    /// with [`Error::Unsupported`] if the server cannot. This does not flush
    /// the directory that holds the name.
    pub fsync: bool,
}

/// How far a download has come.
///
/// Keep it to resume: give the same value again, with the sink positioned at
/// [`offset`](Self::offset). It is advanced as the sink accepts bytes, so it stays right when
/// an operation times out or its future is dropped. A sink that accepts bytes
/// before it writes them has to be flushed before that means the file has them.
///
/// Resuming is refused if the remote size or modification time differ. That
/// catches most changes but proves nothing: modification times count whole
/// seconds and can be set. The caller must know that the remote file, on the
/// same server and account, is the same version.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DownloadCheckpoint {
    path: Option<RemotePath>,
    pub(crate) offset: u64,
    pub(crate) snapshot: Snapshot,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub(crate) size: Option<u64>,
    pub(crate) mtime: Option<u32>,
}

fn bind_path(bound: &mut Option<RemotePath>, path: &RemotePath) -> Result<()> {
    if bound.get_or_insert_with(|| path.clone()) != path {
        return Err(Error::CheckpointMismatch);
    }
    Ok(())
}

impl DownloadCheckpoint {
    /// Restore a saved checkpoint. The caller vouches for the delivered bytes
    /// and the original remote attributes.
    pub fn resume(path: RemotePath, offset: u64, size: Option<u64>, mtime: Option<u32>) -> Self {
        Self {
            path: Some(path),
            offset,
            snapshot: Snapshot { size, mtime },
        }
    }

    /// The remote path. Unset until the first attempt.
    pub fn path(&self) -> Option<&RemotePath> {
        self.path.as_ref()
    }

    /// Bytes delivered to the sink.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// The first reported file size.
    pub fn size(&self) -> Option<u64> {
        self.snapshot.size
    }

    /// The first reported modification time in Unix epoch seconds.
    pub fn mtime(&self) -> Option<u32> {
        self.snapshot.mtime
    }

    pub(crate) fn bind(&mut self, path: &RemotePath) -> Result<()> {
        bind_path(&mut self.path, path)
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
/// It is bound to one path and one [`UploadOptions::exclusive`] by the first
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
/// what was known of it no longer counts, and neither does [`created`](Self::created).
/// An exclusive upload that goes on with the reset checkpoint is then refused as
/// long as a file is there. Of an exclusive one the error itself says that it had
/// made the file, on the server's word or on the one given to
/// [`resume`](Self::resume). Whether that file is still the one at the path is for
/// the caller to find out. If it is, remove it, or go on in it with
/// `UploadCheckpoint::resume(path, 0, true)`, which empties it first. A clone from
/// before the reset is not reset, and must not be used.
#[derive(Debug, Clone, Default)]
pub struct UploadCheckpoint {
    binding: Binding,
    offset: u64,
    /// The caller says that the file is the one this upload made.
    created: bool,
    /// Shared from the first admitted exclusive open until reset.
    creation: Option<CreationCell>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Binding {
    #[default]
    Unbound,
    Restored(RemotePath),
    Bound {
        path: RemotePath,
        exclusive: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartUpload {
    Resume,
    Exclusive,
    Truncate,
}

impl UploadCheckpoint {
    /// A checkpoint from numbers that were kept elsewhere. That `offset` bytes
    /// are in the file at `path`, and with `created` that an exclusive upload
    /// made it, is then the caller's word. An exclusive upload with a nonzero
    /// offset requires `created`, or it fails with [`Error::CheckpointMismatch`].
    pub fn resume(path: RemotePath, offset: u64, created: bool) -> Self {
        Self {
            binding: Binding::Restored(path),
            offset,
            created,
            ..Self::default()
        }
    }

    /// The remote path. Unset until the first attempt.
    pub fn path(&self) -> Option<&RemotePath> {
        match &self.binding {
            Binding::Unbound => None,
            Binding::Restored(path) | Binding::Bound { path, .. } => Some(path),
        }
    }

    /// Bytes the server has acknowledged.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Whether an exclusive upload made the file, as the server has said, or the
    /// caller to [`resume`](Self::resume). That upload then continues in it. This
    /// can become true without another attempt, when a session reads the answer to an earlier one.
    pub fn created(&self) -> bool {
        self.created
            || self
                .creation
                .as_ref()
                .is_some_and(|cell| cell.get().is_some())
    }

    pub(crate) fn offset_mut(&mut self) -> &mut u64 {
        &mut self.offset
    }

    pub(crate) fn check_binding(&self, path: &RemotePath, exclusive: bool) -> Result<()> {
        if self.path().is_some_and(|bound| bound != path)
            || matches!(self.binding, Binding::Bound { exclusive: bound, .. } if bound != exclusive)
            || (exclusive && self.offset != 0 && !self.created())
        {
            return Err(Error::CheckpointMismatch);
        }
        Ok(())
    }

    pub(crate) fn bind(&mut self, path: &RemotePath, exclusive: bool) -> Result<StartUpload> {
        self.check_binding(path, exclusive)?;
        self.binding = Binding::Bound {
            path: path.clone(),
            exclusive,
        };
        Ok(if self.offset > 0 || (exclusive && self.created()) {
            StartUpload::Resume
        } else if exclusive {
            StartUpload::Exclusive
        } else {
            StartUpload::Truncate
        })
    }

    pub(crate) fn witness(&self) -> CreationCell {
        self.creation.clone().unwrap_or_default()
    }

    pub(crate) fn asked(&mut self, cell: CreationCell) {
        self.creation = Some(cell);
    }
}

/// Equality includes the identity of shared evidence. Independent attempts
/// can still receive different answers even when their offsets agree.
impl PartialEq for UploadCheckpoint {
    fn eq(&self, other: &Self) -> bool {
        (&self.binding, self.offset, self.created) == (&other.binding, other.offset, other.created)
            && match (&self.creation, &other.creation) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }
}

impl Eq for UploadCheckpoint {}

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
    /// The server kept it: it refused to remove it, or could not be asked.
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
    pub id: u64,
    /// The path that was to be replaced.
    pub path: RemotePath,
    /// The temporary name next to it.
    pub temporary: RemotePath,
    /// The state of `path`.
    pub publication: Publication,
    /// The state of `temporary`.
    pub leftover: Leftover,
    /// Result of removing the temporary name, if attempted and settled.
    pub cleanup: Option<crate::Outcome>,
}

impl InterruptedUpload {
    /// Either published or undone, without a temporary file left over.
    pub(crate) fn is_settled(&self) -> bool {
        self.publication != Publication::Unknown && self.leftover == Leftover::None
    }
}
#[test]
fn exclusive_attempts_share_one_witness_until_reset() {
    let mut checkpoint = UploadCheckpoint::default();
    let before = checkpoint.clone();
    let first = checkpoint.witness();
    checkpoint.asked(std::sync::Arc::clone(&first));
    let bound = checkpoint.clone();
    for _ in 0..2048 {
        let next = checkpoint.witness();
        assert!(Arc::ptr_eq(&first, &next));
        checkpoint.asked(next);
    }
    assert_eq!(bound, checkpoint);
    checkpoint = UploadCheckpoint::default();
    first.set(()).unwrap();
    assert!(bound.created());
    assert!(!before.created());
    assert!(!checkpoint.created());
    assert_eq!(before, checkpoint);
}
