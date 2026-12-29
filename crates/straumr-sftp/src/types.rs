//! Options and results of the operations.

use std::sync::Arc;
use std::time::Duration;

use straumr_crypto::rng::{EntropySource, OsRng};
use straumr_time::Clock;

use crate::RemotePath;
use crate::change::{CreationCell, DroppedFile, DroppedFiles};
use crate::error::{Error, Result, Setting, SettingFault};
use crate::limits::{self, MAX_TIMEOUT};
use crate::model::{Attrs, Handle, Mode, OpenOptions, RemoteName};

/// A session timeout, positive and at most one day. One that ends past what the
/// clock can represent ends at its last instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionTimeout(Duration);

impl SessionTimeout {
    /// Validate a configured duration.
    pub fn new(duration: Duration) -> Result<Self> {
        Self::checked(duration)
            .ok_or_else(|| Error::config(Setting::Timeout, SettingFault::OutOfRange))
    }
    pub(crate) const fn checked(duration: Duration) -> Option<Self> {
        if duration.is_zero() || duration.as_nanos() > MAX_TIMEOUT.as_nanos() {
            None
        } else {
            Some(Self(duration))
        }
    }

    /// The duration to apply to this phase.
    pub fn get(self) -> Duration {
        self.0
    }
}

macro_rules! transfer_setting {
    ($name:ident, $number:ty, $max:expr) => {
        /// Validated transfer setting for [`SessionOptions`].
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $name($number);

        impl $name {
            /// Largest supported value.
            pub const MAX: $number = $max;

            /// Accept values from one through the maximum, inclusive.
            pub const fn new(value: $number) -> Option<Self> {
                if value > 0 && value <= Self::MAX {
                    Some(Self(value))
                } else {
                    None
                }
            }

            /// Configured upper bound.
            pub fn get(self) -> $number {
                self.0
            }
        }
    };
}

transfer_setting!(ChunkSize, u32, limits::MAX_CHUNK);
transfer_setting!(TransferWindow, usize, limits::MAX_WINDOW);

/// Ceilings of one transfer, as [`transfer_limits`](crate::Sftp::transfer_limits) gives
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransferLimits {
    /// Bytes asked for in one read request.
    pub read_bytes: u32,
    /// Bytes of data in one write request.
    pub write_bytes: usize,
    /// Requests in flight.
    pub requests: usize,
}

/// Limits that hold for a whole session.
///
/// ```
/// use straumr_sftp::{ChunkSize, SessionOptions, TransferWindow};
/// use std::time::Duration;
/// let options = SessionOptions::default();
/// assert!(options.clock.is_none());
/// assert_eq!(options.connect_timeout.get(), Duration::from_secs(30));
/// assert_eq!(options.idle_timeout.get(), Duration::from_secs(60));
/// assert_eq!(options.shutdown_timeout.get(), Duration::from_secs(5));
/// assert_eq!(options.last_words_timeout.get(), Duration::from_secs(2));
/// assert_eq!(options.chunk_size.get(), 32_768);
/// assert_eq!(options.window.get(), 64);
/// assert_eq!(options.max_entries, 1_000_000);
/// assert_eq!(options.max_listing_bytes, 256 * 1024 * 1024);
/// assert!(ChunkSize::new(0).is_none());
/// assert!(ChunkSize::new(255 * 1024 + 1).is_none());
/// assert!(TransferWindow::new(0).is_none());
/// assert!(TransferWindow::new(513).is_none());
/// ```
#[derive(Clone)]
pub struct SessionOptions {
    /// The clock that every limit of the session is measured and waited for on.
    /// With `None`, the default, it is the driver's own: the system's, or that of
    /// the Tokio runtime in which connecting begins.
    ///
    /// A blocking session needs a clock whose sleeps end while its thread waits.
    /// That of a Tokio runtime does so only if another thread runs the runtime.
    ///
    /// `ssh` uses real time for its network timeout derived from `connect_timeout`.
    /// A blocking reader or writer cannot be interrupted by this clock.
    /// Tokio uses runtime timers to poll for child exit on every platform
    /// and to retry stderr reads on Windows. Pausing runtime time can delay
    /// those polls even while the session clock advances.
    pub clock: Option<Arc<dyn Clock>>,
    /// Where the random part of a temporary name comes from, for an atomic upload.
    /// Defaults to the system's [`OsRng`].
    pub entropy: Arc<dyn EntropySource>,
    /// Time allowed from the call until the session can be used. It covers
    /// the network connection, the key exchange and the login. Starting the
    /// process counts too but cannot be interrupted. Must be positive and at
    /// most one day.
    /// Defaults to 30 seconds.
    pub connect_timeout: SessionTimeout,
    /// How long to wait without progress once connected. Progress is a complete
    /// reply or output accepted by the transport. A server that sends a reply
    /// one byte at a time makes none. Time spent in a local source or sink is free, and
    /// so is time between operations. An operation whose future is dropped has
    /// used up what it waited.
    /// Defaults to 60 seconds.
    pub idle_timeout: SessionTimeout,
    /// Time allowed to flush output and wait for the peer during close.
    /// Defaults to 5 seconds.
    pub shutdown_timeout: SessionTimeout,
    /// Time allowed to collect process status and stderr after a pipe closes. Of
    /// stderr that went to a file of yours there is nothing to collect.
    /// Defaults to 2 seconds.
    pub last_words_timeout: SessionTimeout,
    /// Bytes per read and write request.
    /// Defaults to 32 KiB. The maximum is 255 KiB. Each direction falls
    /// back to a ceiling of 32 KiB without a reported limit. Server limits
    /// can lower it further. See [`transfer_limits`](crate::Sftp::transfer_limits).
    pub chunk_size: ChunkSize,
    /// Limit on in-flight reads or writes per transfer. Defaults to 64,
    /// maximum 512. Reads of unknown length start with one request.
    pub window: TransferWindow,
    /// How many entries one directory listing may have. Defaults to 1,000,000.
    /// The scan allows two extra entries for `.` and `..` across all replies.
    pub max_entries: usize,
    /// Byte budget per listing, default 256 MiB. Counts returned entry
    /// structures, filenames, extended attribute records and their names
    /// and data. Excludes spare capacity and allocator overhead.
    pub max_listing_bytes: usize,
}

impl std::fmt::Debug for SessionOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionOptions")
            .field("connect_timeout", &self.connect_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("shutdown_timeout", &self.shutdown_timeout)
            .field("last_words_timeout", &self.last_words_timeout)
            .field("chunk_size", &self.chunk_size)
            .field("window", &self.window)
            .field("max_entries", &self.max_entries)
            .field("max_listing_bytes", &self.max_listing_bytes)
            .finish_non_exhaustive()
    }
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            clock: None,
            entropy: Arc::new(OsRng),
            connect_timeout: limits::CONNECT,
            idle_timeout: limits::IDLE,
            shutdown_timeout: limits::SHUTDOWN,
            last_words_timeout: limits::LAST_WORDS,
            chunk_size: limits::CHUNK,
            window: limits::WINDOW,
            max_entries: limits::DEFAULT_MAX_ENTRIES,
            max_listing_bytes: limits::LISTING_BYTES,
        }
    }
}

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
    pub(crate) fn creation_attrs(self) -> Attrs {
        match self {
            Self::ServerDefault => Attrs::default(),
            Self::OnCreate(mode) => Attrs::with_permissions(mode),
            Self::Exact(_) => Attrs::with_permissions(Mode::new(0o600)),
        }
    }

    /// What to set on the complete file.
    pub(crate) fn final_attrs(self) -> Option<Attrs> {
        match self {
            Self::ServerDefault | Self::OnCreate(_) => None,
            Self::Exact(mode) => Some(Attrs::with_permissions(mode)),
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
/// It is bound to one path and one [`UploadOptions::exclusive`] by its first
/// use. Anything else is [`Error::CheckpointMismatch`] until it is reset. It does not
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

/// One entry of a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// The entry's name.
    pub name: RemoteName,
    /// Its attributes, without following a symbolic link.
    pub attrs: Attrs,
}

impl DirEntry {
    /// Retained storage excluding spare capacity, allocator overhead and the decoded batch.
    pub(crate) fn retained_bytes(&self) -> usize {
        let Self { name, attrs } = self;
        let Attrs {
            size: _,
            owner: _,
            permissions: _,
            file_type: _,
            times: _,
            extended,
        } = attrs;
        let mut bytes = size_of::<Self>() + name.as_bytes().len();
        for record in extended.iter() {
            let crate::ExtensionRecord { name, data } = record;
            bytes += size_of_val(record) + name.len() + data.len();
        }
        bytes
    }
}

/// How the server answered the optional limits query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LimitNegotiation {
    /// No advertisement for this extension.
    Absent,
    /// The server listed only other versions. See the advertised extensions.
    OtherVersion,
    /// The supported query was refused. Transfers use the unstated defaults.
    Declined(crate::proto::Status),
    /// A valid reply, possibly with every limit unstated.
    Reported(crate::Limits),
}

impl LimitNegotiation {
    pub(crate) fn effective(&self) -> crate::Limits {
        match self {
            Self::Reported(limits) => *limits,
            Self::Absent | Self::OtherVersion | Self::Declined(_) => crate::Limits::default(),
        }
    }
}

/// An open remote file. It belongs to the session that opened it.
///
/// Use `close_file` to receive the server's close status. A file that is dropped
/// is closed by the next operation of its session that asks the server something,
/// or by the session's `close`. If it was open for writing and the server refuses
/// to close it, or the session ends before, `take_dropped_changes` tells of it,
/// or else `close` fails with [`Error::Unsettled`]: some servers store the last of
/// the data only then. A file that is still held when the session closes is not
/// in that account.
#[derive(Debug)]
#[must_use = "dropping this file schedules it for cleanup"]
pub struct RemoteFile {
    pub(crate) handle: Handle,
    pub(crate) dropped_files: Option<std::sync::Weak<DroppedFiles>>,
    pub(crate) path: RemotePath,
    pub(crate) options: OpenOptions,
}

impl Drop for RemoteFile {
    fn drop(&mut self) {
        if let Some(queue) = self
            .dropped_files
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
        {
            queue.lock().push(DroppedFile {
                handle: self.handle.clone(),
                path: self.path.clone(),
                writes: self.options.writes(),
            });
        }
    }
}

pub(crate) fn validate_timeout(timeout: Duration) -> Result<()> {
    if SessionTimeout::checked(timeout).is_none() {
        return Err(Error::config(Setting::Timeout, SettingFault::OutOfRange));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_timeout_is_positive_and_at_most_a_day() {
        let tick = Duration::from_nanos(1);
        let day = MAX_TIMEOUT;
        for valid in [tick, day] {
            assert_eq!(SessionTimeout::new(valid).unwrap().get(), valid);
        }
        for invalid in [Duration::ZERO, day + tick, Duration::MAX] {
            assert!(matches!(
                SessionTimeout::new(invalid),
                Err(Error::InvalidConfig(error)) if error.setting() == Setting::Timeout
                    && error.fault() == SettingFault::OutOfRange
            ));
        }
    }
}

#[test]
fn exclusive_attempts_share_one_witness_until_reset() {
    let mut checkpoint = UploadCheckpoint::default();
    let before = checkpoint.clone();
    let first = checkpoint.witness();
    checkpoint.asked(first.clone());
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
