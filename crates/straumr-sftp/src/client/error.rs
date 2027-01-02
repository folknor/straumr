//! Errors. A message is about this layer: what caused it is only in `source()`.

use std::{fmt, io};

use straumr_base::entropy::EntropyError;

use super::ledger::{DroppedChanges, DroppedCounts, Mutation};
#[cfg(any(test, straumr_sftp_peer))]
use crate::cause::IoCause;
use crate::failure::Failure;
#[cfg(any(test, straumr_sftp_peer))]
use crate::failure::LaunchError;
use crate::local::{LocalFault, LocalOp, LocalPathFault};
use crate::model::{PathFault, RemotePath, StatusCode, TimeoutKind};
use crate::proto::{Extension, Op, Violation};
use crate::session::{Misuse, SessionError, SessionLimit};
use crate::settings::InvalidConfig;
use crate::text::{ForeignText, WholeLine};

/// Why the transfer no longer matches its checkpoint or opening metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Change {
    /// Its size or time differs from the checkpoint.
    CheckpointMismatch,
    /// It is shorter than the checkpoint.
    ShorterThanCheckpoint,
    /// It ended before its size.
    EarlyEof,
    /// During the transfer.
    DuringTransfer,
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CheckpointMismatch => "its size or time differs from the checkpoint",
            Self::ShorterThanCheckpoint => "it is shorter than the checkpoint",
            Self::EarlyEof => "it ended before its size",
            Self::DuringTransfer => "during the transfer",
        })
    }
}

/// A transfer, session or encoding bound.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Limit {
    /// File size allowed by the caller.
    MaxSize {
        /// Maximum bytes, including any resumed prefix.
        limit: crate::model::ByteCount,
        /// The size that the server reported for the open file, if it did. The file can
        /// have another by now.
        reported: Option<crate::model::ByteCount>,
    },
    /// Directory entry count allowed by the caller.
    MaxEntries {
        /// The directory being listed.
        path: RemotePath,
        /// Maximum entries, excluding dot entries.
        limit: crate::model::EntryLimit,
    },
    /// Byte budget for directory listings.
    ListingBytes {
        /// The directory being listed.
        path: RemotePath,
        /// Maximum accounted bytes.
        limit: crate::model::ListingBytes,
    },
    /// The file or directory listing cannot fit in local memory.
    Collection(RemotePath),
    /// Decoded replies waiting for collection.
    ReplyBytes(usize),
    /// Open handles, including those waiting for cleanup.
    OpenFiles(usize),
    /// Component budget for recursive directory creation.
    DirectoryDepth(usize),
    /// Byte budget of missing ancestors.
    DirectoryBytes(usize),
    /// Ordinary request slots.
    Outstanding(usize),
    /// Abandoned handle close reserve.
    Cleanup(usize),
    /// Encoded request or field size.
    RequestTooLong {
        /// Request being encoded.
        operation: Op,
        /// Maximum body size, in bytes.
        limit: usize,
    },
    /// The header and handle leave no room for a single data byte.
    NoWriteRoom {
        /// Size of the server handle.
        handle_bytes: usize,
        /// Maximum body size.
        limit: usize,
    },
    /// File offset exceeds 64 bits.
    Offset,
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MaxSize { limit, .. } => write!(f, "the file exceeds {limit} bytes"),
            Self::MaxEntries { path, limit } => {
                write!(f, "too many entries in {path} (limit {limit})")
            }
            Self::ListingBytes { path, limit } => {
                write!(f, "listing of {path} exceeds {limit} bytes")
            }
            Self::Collection(path) => write!(f, "cannot collect the reply for {path}"),
            Self::ReplyBytes(_) => f.write_str("decoded replies exceed the session byte budget"),
            Self::OpenFiles(_) => f.write_str("too many open files"),
            Self::DirectoryDepth(n) => write!(f, "more than {n} directory ancestors"),
            Self::DirectoryBytes(n) => write!(f, "directory ancestors exceed {n} bytes"),
            Self::Outstanding(_) => f.write_str("too many outstanding requests"),
            Self::Cleanup(_) => f.write_str("too many handles to clean up"),
            Self::RequestTooLong { operation, limit } => {
                write!(f, "the {operation} request exceeds {limit} bytes")
            }
            Self::NoWriteRoom {
                handle_bytes,
                limit,
            } => write!(
                f,
                "no write fits a {handle_bytes}-byte handle in {limit} bytes"
            ),
            Self::Offset => f.write_str("a file offset beyond 64 bits"),
        }
    }
}

/// A server capability required by an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Capability {
    /// Support for the required extension version.
    Extension(Extension),
    /// Reporting the size of an open file that was known to have one.
    OpenFileSize,
    /// Reporting the times of an open file.
    OpenFileTimes,
}

/// The result of an SFTP operation.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// The budget that expired, with the configured length where there is one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expired {
    /// Opening a session.
    Connect(crate::settings::SessionTimeout),
    /// No transport progress.
    Idle(crate::settings::SessionTimeout),
    /// Absolute deadline.
    Deadline,
}

impl Expired {
    pub(crate) fn error(self, failure: Failure) -> Error {
        Error::TimedOut {
            limit: self,
            failure,
        }
    }

    /// Classification used by diagnostics.
    pub fn kind(self) -> TimeoutKind {
        match self {
            Self::Connect(_) => TimeoutKind::Connect,
            Self::Idle(_) => TimeoutKind::Idle,
            Self::Deadline => TimeoutKind::Deadline,
        }
    }
    /// Configured length, absent for an absolute deadline.
    pub fn duration(self) -> Option<std::time::Duration> {
        match self {
            Self::Connect(t) | Self::Idle(t) => Some(t.get()),
            Self::Deadline => None,
        }
    }
}

/// Which internal SFTP invariant failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InternalFault {
    /// A driver of this crate broke the contract of its session.
    Session(Misuse),
    /// A request was made before the opening was over.
    EarlyRequest,
    /// A checked reply did not match the ticket that requested it.
    ReplyType,
    /// A blocking operation did not finish.
    BlockingPending,
    /// A change has no entry.
    MissingEntry,
    /// An opened file has no handle.
    MissingHandle,
}

impl fmt::Display for InternalFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Session(misuse) => return misuse.fmt(f),
            Self::EarlyRequest => "a request was made before the opening was over",
            Self::ReplyType => "a checked reply disagreed with its ticket",
            Self::BlockingPending => "a blocking operation did not finish",
            Self::MissingEntry => "a change has no entry",
            Self::MissingHandle => "an opened file has no handle",
        })
    }
}

/// Everything that can go wrong.
///
/// Query the client's `is_usable()` after an operation to determine whether
/// the connection can still be used.
///
/// Keep the intended host and port alongside each connection attempt for logging.
/// Both drivers take the server in the SSH settings passed to [`over_ssh`](crate::Sftp::over_ssh).
/// Neither the SFTP client nor its errors expose that endpoint. Opening can fail
/// before you receive a client or even before a session number is assigned.
/// Use [`Error::session`] when available to find the corresponding diagnostic events.
///
/// If the session ends before the server has answered a request that changes
/// something, the error is [`Error::Unconfirmed`], or for the rename of an atomic
/// upload [`Error::CommitUnknown`], which has one more cause. With any other error
/// the server has answered every such request of the call, or cannot have acted on it. There are two
/// exceptions. Of the data of an upload the checkpoint says how much is known to be
/// written, and more can be. And what an atomic upload does to its temporary file
/// is in `Sftp::interrupted_upload`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Error {
    /// The connection settings cannot be used. Nothing was started.
    InvalidConfig(InvalidConfig),
    /// The remote path cannot be used. No request for this operation was sent.
    InvalidPath(PathFault),
    /// The path cannot name a local file. It is not in here.
    InvalidLocalPath(LocalPathFault),
    /// The handle belongs to another session.
    ForeignHandle,
    /// The checkpoint was begun for another remote path, or with another
    /// [`UploadOptions::overwrite`](crate::UploadOptions::overwrite), or lacks
    /// confirmation of creation for a nonzero exclusive resume.
    CheckpointMismatch,
    /// A mistake of this crate.
    Internal(InternalFault),
    /// [`SessionOptions::entropy`](crate::SessionOptions::entropy) gave no random bytes for
    /// a temporary upload name. No temporary file was requested.
    RandomUnavailable(EntropyError),
    /// The entropy source generated the destination itself as the temporary name.
    TemporaryNameCollision,
    #[cfg(any(test, straumr_sftp_peer))]
    /// All places for blocking workers are in use.
    WorkerCapacity {
        /// The role that needed a place.
        role: straumr_host::ThreadRole,
        /// Number of places in the shared pool.
        limit: crate::model::WorkerLimit,
        /// The attempt that needed the place.
        session: Option<straumr_base::ids::SessionId>,
    },
    #[cfg(any(test, straumr_sftp_peer))]
    /// A named SFTP driver thread could not be started.
    WorkerSpawn {
        /// Attempt that failed, when launched for a session.
        session: Option<straumr_base::ids::SessionId>,
        /// Role of the driver thread.
        role: straumr_host::ThreadRole,
        /// The thread creation error.
        source: IoCause,
    },
    /// No SFTP session could be set up.
    Connect(Failure),
    /// SSH could not resolve trust, agree on a host key scheme or verify the host.
    HostKey(Failure),
    /// SSH could not authenticate the requested user.
    Authentication(Failure),
    /// A time limit expired.
    TimedOut {
        /// Which one.
        limit: Expired,
        /// What was known by then. Nothing more was waited for.
        failure: Failure,
    },
    /// The connection ended while the session was in use.
    Closed(Failure),
    /// An earlier failure ended this session. Connect again.
    Disconnected,
    /// The server broke the protocol.
    Protocol {
        /// How.
        violation: Violation,
        /// The number of the session.
        session: Option<straumr_base::ids::SessionId>,
    },
    /// A directory listing contained an unsafe name.
    UnsafeName(RemotePath, ForeignText, PathFault),
    /// The server refused a request.
    Status {
        /// The server's outcome code.
        code: StatusCode,
        /// The server's text.
        message: ForeignText,
        /// The request that was refused.
        operation: Op,
        /// The remote path involved.
        path: RemotePath,
        /// Both operands and their roles for link and rename requests.
        operands: Option<Box<Mutation>>,
    },
    /// The session ended without an answer to a request that may have reached the server.
    /// The change may have been made or not.
    Unconfirmed {
        /// What the server was asked for.
        change: Mutation,
        /// What ended the session.
        source: Box<Error>,
    },
    /// MKDIR was refused and the follow-up directory check itself failed.
    DirectoryCheck {
        /// The original refusal, including the directory name.
        creation: Box<Error>,
        /// The failure of STAT or OPENDIR.
        source: Box<Error>,
    },
    /// A positional read failed after delivering a prefix.
    PartialRead {
        /// Number of bytes copied into the caller's buffer.
        delivered: crate::model::Delivered,
        /// What prevented reading the rest.
        source: Box<Error>,
    },
    /// `write_at` failed after part of the data was written.
    PartialWrite {
        /// How many bytes, from the first on, the server says it has written. Of
        /// a part that it refused it can have written the beginning: with
        /// [`Error::Status`] as the source that is the one after these. No other
        /// was sent.
        confirmed: crate::model::Confirmed,
        /// What the rest failed on.
        source: Box<Error>,
    },
    /// The session was closed, and calls, or files open for writing, had been
    /// dropped before. Nobody has asked what became of their changes, and not all
    /// of those are known to be made. See `Sftp::take_dropped_changes`.
    Unsettled {
        /// All that nobody has asked about.
        dropped: DroppedChanges,
        /// What else went wrong while closing.
        source: Option<Box<Error>>,
    },
    /// A path exists but is not a directory.
    NotADirectory {
        /// The path that was expected to be a directory.
        path: RemotePath,
    },
    /// The server lacks a capability the operation needs.
    Unsupported(Capability),
    /// An upload cannot be resumed since the server did not say how long the file is.
    SizeUnknown {
        /// The file.
        path: RemotePath,
        /// What the server said instead.
        evidence: super::FileEvidence,
    },
    /// A limit the caller set, or a fixed limit of this crate, was reached.
    LimitExceeded(Limit),
    /// The file no longer matches the transfer evidence. Bytes already
    /// delivered must be discarded. Resumable transfers reset the checkpoint.
    Changed(RemotePath, Change),
    /// After an upload the remote file does not have the expected size.
    /// Resumable uploads reset the checkpoint: see
    /// [`UploadCheckpoint`](crate::UploadCheckpoint) for what that means for an
    /// exclusive one.
    SizeMismatch {
        /// Remote file checked after writing.
        path: RemotePath,
        /// Bytes sent.
        expected: crate::model::Offset,
        /// Size the server reports.
        actual: crate::model::ByteCount,
    },
    /// The local source or sink failed.
    Local {
        /// What was done with it.
        operation: LocalOp,
        /// Its own error.
        source: LocalFault,
    },
    /// I/O on a named local file failed.
    LocalFile {
        /// The local file involved in the operation.
        path: std::path::PathBuf,
        /// What was done with it.
        operation: LocalOp,
        /// The local cause.
        source: LocalFault,
    },
    /// Nobody can tell whether an atomic upload was published. The target may have
    /// the new contents. `Sftp::interrupted_upload` says what is known of the
    /// temporary file.
    ///
    /// Either the session ended before the server answered the rename. Or the
    /// server refused the rename, and then the temporary file, which it had
    /// confirmed to have made, was not there to be removed: the rename was done
    /// after all, or somebody else removed the file. The session can go on after
    /// that.
    CommitUnknown {
        /// The intended final name.
        target: RemotePath,
        /// The temporary remote name.
        temporary: RemotePath,
        /// What ended the session, or [`Error::Status`] with the refusal of the
        /// rename. [`Error::status`] does not look in here, since that refusal
        /// is in doubt.
        source: Box<Error>,
    },
}

impl Error {
    /// Whether a resumable transfer must discard its checkpoint. It has done so
    /// itself when it returns this error. An exclusive upload then no longer
    /// counts the file as its own: see [`UploadCheckpoint`](crate::UploadCheckpoint).
    pub fn invalidates_checkpoint(&self) -> bool {
        matches!(self, Self::Changed(..) | Self::SizeMismatch { .. })
    }

    pub(crate) fn with_local_path(self, path: &crate::local::LocalPath) -> Self {
        match self {
            Self::Local { operation, source } => Self::LocalFile {
                path: path.as_ref().to_owned(),
                operation,
                source,
            },
            error => error,
        }
    }

    /// Whether the server said that the file does not exist.
    pub fn is_not_found(&self) -> bool {
        self.status().is_some_and(StatusCode::means_absent)
    }

    /// Whether the server denied permission.
    pub fn is_permission_denied(&self) -> bool {
        self.status().is_some_and(StatusCode::denied)
    }

    /// Bounded log metadata without paths, server messages, SSH output or foreign errors.
    /// Use [`crate::WithCauses`] only where those details may be disclosed.
    pub fn metadata(&self) -> ErrorMetadata {
        ErrorMetadata {
            kind: self.kind(),
            session: self.session(),
            status: self.status(),
            dropped: if let Self::Unsettled { dropped, .. } = self {
                Some(dropped.counts())
            } else {
                None
            },
        }
    }
    /// The diagnostic session number carried by this error or its underlying failure.
    /// Both drivers assign it before resolving SSH trust. Clock setup can fail
    /// earlier. Argument errors, individual request refusals and [`Self::Disconnected`]
    /// carry no number. A missing number does not guarantee a usable session.
    pub fn session(&self) -> Option<straumr_base::ids::SessionId> {
        self.details().0
    }

    // Every wrapper chooses both projections together. Status forwarding and
    // retry semantics have independent rules.
    fn details(
        &self,
    ) -> (
        Option<straumr_base::ids::SessionId>,
        Option<&(dyn std::error::Error + 'static)>,
    ) {
        use std::error::Error as _;
        match self {
            Self::Connect(f)
            | Self::HostKey(f)
            | Self::Authentication(f)
            | Self::TimedOut { failure: f, .. }
            | Self::Closed(f) => (f.session(), f.cause()),
            Self::Protocol { session, .. } => (*session, None),
            #[cfg(any(test, straumr_sftp_peer))]
            Self::WorkerCapacity { session, .. } => (*session, None),
            Self::InvalidConfig(e) => (None, e.source()),
            Self::InvalidLocalPath(LocalPathFault::Unresolved(source)) => (None, Some(&**source)),
            #[cfg(any(test, straumr_sftp_peer))]
            Self::WorkerSpawn {
                session, source, ..
            } => (*session, Some(&**source)),
            Self::DirectoryCheck { source, .. }
            | Self::CommitUnknown { source, .. }
            | Self::Unconfirmed { source, .. }
            | Self::PartialRead { source, .. }
            | Self::PartialWrite { source, .. }
            | Self::Unsettled {
                source: Some(source),
                ..
            } => (source.session(), Some(source.as_ref())),
            Self::Local { source, .. } | Self::LocalFile { source, .. } => {
                (None, Some(source.cause()))
            }
            Self::RandomUnavailable(error) => (None, Some(error)),
            Self::Unsettled { source: None, .. }
            | Self::InvalidPath(..)
            | Self::InvalidLocalPath(..)
            | Self::ForeignHandle
            | Self::CheckpointMismatch
            | Self::Internal(..)
            | Self::TemporaryNameCollision
            | Self::Disconnected
            | Self::UnsafeName(..)
            | Self::Status { .. }
            | Self::NotADirectory { .. }
            | Self::Unsupported(..)
            | Self::SizeUnknown { .. }
            | Self::LimitExceeded(..)
            | Self::Changed(..)
            | Self::SizeMismatch { .. } => (None, None),
        }
    }

    /// Say whose this is, if that was not known where it was made.
    pub(crate) fn in_session(mut self, id: straumr_base::ids::SessionId) -> Self {
        match &mut self {
            Self::Protocol { session, .. } => {
                session.get_or_insert(id);
            }
            #[cfg(any(test, straumr_sftp_peer))]
            Self::WorkerCapacity { session, .. } | Self::WorkerSpawn { session, .. } => {
                session.get_or_insert(id);
            }
            Self::InvalidConfig(..)
            | Self::InvalidPath(..)
            | Self::InvalidLocalPath(..)
            | Self::ForeignHandle
            | Self::CheckpointMismatch
            | Self::Internal(..)
            | Self::RandomUnavailable(..)
            | Self::TemporaryNameCollision
            | Self::Connect(..)
            | Self::HostKey(..)
            | Self::Authentication(..)
            | Self::TimedOut { .. }
            | Self::Closed(..)
            | Self::Disconnected
            | Self::UnsafeName(..)
            | Self::Status { .. }
            | Self::Unconfirmed { .. }
            | Self::DirectoryCheck { .. }
            | Self::PartialRead { .. }
            | Self::PartialWrite { .. }
            | Self::Unsettled { .. }
            | Self::NotADirectory { .. }
            | Self::Unsupported(..)
            | Self::SizeUnknown { .. }
            | Self::LimitExceeded(..)
            | Self::Changed(..)
            | Self::SizeMismatch { .. }
            | Self::Local { .. }
            | Self::LocalFile { .. }
            | Self::CommitUnknown { .. } => {}
        }
        self
    }

    /// The refusal code for [`Self::Status`] or a partial read or write wrapping it.
    /// [`Self::DirectoryCheck`] reports the original creation refusal.
    /// Other errors, including [`Self::CommitUnknown`], return `None`.
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Error::Status { code, .. } => Some(*code),
            Error::DirectoryCheck { creation, .. } => creation.status(),
            Error::PartialRead { source, .. } | Error::PartialWrite { source, .. } => {
                source.status()
            }
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidConfig(invalid) => write!(f, "invalid SFTP settings: {invalid}"),
            Error::RandomUnavailable(_) => {
                f.write_str("no random bytes for the name of a temporary file")
            }
            Error::TemporaryNameCollision => {
                f.write_str("temporary upload name collides with its destination")
            }
            Error::InvalidPath(text) => write!(f, "invalid remote path: {text}"),
            Error::InvalidLocalPath(text) => write!(f, "invalid local path: {text}"),
            #[cfg(any(test, straumr_sftp_peer))]
            Error::WorkerCapacity { limit, .. } => {
                write!(f, "all {limit} blocking worker places in use")
            }
            #[cfg(any(test, straumr_sftp_peer))]
            Error::WorkerSpawn { role, .. } => write!(f, "cannot start the {} thread", role.name()),
            Error::ForeignHandle => f.write_str("the handle was not opened by this session"),
            Error::CheckpointMismatch => f.write_str("the checkpoint does not fit this transfer"),
            Error::Internal(text) => write!(f, "internal SFTP error: {text}"),
            Error::Connect(failure) => write!(f, "cannot open an SFTP session: {failure}"),
            Error::HostKey(failure) => write!(f, "host key verification failed: {failure}"),
            Error::Authentication(failure) => write!(f, "authentication failed: {failure}"),
            Error::TimedOut { limit, failure } => {
                write!(f, "timed out: {}", limit.kind())?;
                if let Some(length) = limit.duration() {
                    write!(f, " ({length:?})")?;
                }
                if failure.is_silent() {
                    return Ok(());
                }
                write!(f, ": {failure}")
            }
            Error::Closed(failure) => write!(f, "the SFTP connection closed: {failure}"),
            Error::Disconnected => f.write_str("the SFTP session has already ended"),
            Error::UnsafeName(path, _, PathFault::ExcessDotEntries) => {
                write!(
                    f,
                    "the listing of {path} contains more than two dot entries"
                )
            }
            Error::UnsafeName(path, name, _) => {
                write!(f, "the listing of {path} holds the unsafe name \"{name}\"")
            }
            Error::Protocol { violation, .. } => write!(f, "SFTP protocol error: {violation}"),
            Error::Status {
                code,
                message,
                operation,
                path,
                operands,
            } => {
                if let Some(change) = operands {
                    write!(f, "{change}: ")?;
                } else {
                    write!(f, "{operation} {path}: ")?;
                }
                let code = code.as_raw();
                if message.is_empty() {
                    write!(f, "SFTP status {code}")
                } else {
                    write!(f, "{message} (SFTP status {code})")
                }
            }
            Error::Unconfirmed { change, .. } => write!(
                f,
                "the SFTP session ended before the server confirmed: {change}"
            ),
            Error::DirectoryCheck { creation, .. } => {
                write!(f, "{creation}, then checking the directory failed")
            }
            Error::PartialRead { delivered, .. } => {
                write!(f, "read {delivered} bytes before the failure")
            }
            Error::PartialWrite { confirmed, .. } => {
                write!(f, "writing failed after {confirmed} bytes")
            }
            Error::Unsettled { dropped, .. } => {
                f.write_str("changes of dropped calls were refused, cut off or not confirmed:")?;
                let mut separator = " ";
                let mut changes = dropped.changes.iter().filter(|change| !change.is_done());
                let mut uploads = dropped.uploads.iter().filter(|upload| !upload.is_settled());
                for change in changes.by_ref().take(crate::limits::EXAMPLES) {
                    write!(f, "{separator}{}", change.change())?;
                    separator = ", ";
                }
                for upload in uploads.by_ref().take(crate::limits::EXAMPLES) {
                    write!(f, "{separator}atomic upload of {}", upload.path)?;
                    separator = ", ";
                }
                let omitted = changes.count() + uploads.count();
                if omitted != 0 {
                    write!(f, "{separator}{omitted} more")?;
                    separator = ", ";
                }
                if dropped.forgotten.get() != 0 {
                    write!(f, "{separator}{} forgotten", dropped.forgotten)?;
                }
                Ok(())
            }
            Error::NotADirectory { path } => {
                write!(f, "{path} exists and is not a directory")
            }
            Error::Unsupported(capability) => {
                let what = match capability {
                    Capability::Extension(extension) => extension.name,
                    Capability::OpenFileSize => "stating the size of an open file",
                    Capability::OpenFileTimes => "stating the times of an open file",
                };
                write!(f, "the server does not support {what}")
            }
            Error::SizeUnknown { path, .. } => {
                write!(
                    f,
                    "the server does not say how long the open file {path} is"
                )
            }
            Error::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
            Error::Changed(path, text) => write!(f, "the remote file {path} changed: {text}"),
            Error::SizeMismatch {
                path,
                expected,
                actual,
            } => {
                write!(f, "sent {expected} bytes but {path} has {actual}")
            }
            Error::Local { operation, .. } => write!(f, "{operation} failed"),
            Error::LocalFile {
                path, operation, ..
            } => {
                let path = WholeLine(path.as_os_str().as_encoded_bytes());
                write!(f, "{operation} {path} failed")
            }
            Error::CommitUnknown { temporary, .. } => write!(
                f,
                "cannot tell whether the atomic upload by way of {temporary} was published"
            ),
        }
    }
}

// quotes: the paths of the caller, and what the server said.
impl std::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.details().1
    }
}

/// Authentication errors become `PermissionDenied`. Other SSH setup failures
/// become `Other`, except for expiry of the connection budget (`TimedOut`).
/// Uncertain outcomes and local `Interrupted` or `WouldBlock` errors also become
/// `Other` to avoid automatic retries. Local I/O can itself report `TimedOut`,
/// so check [`Error::TimedOut`] to identify a session timeout.
impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        let kind = match &error {
            Error::InvalidLocalPath(LocalPathFault::Unresolved(source)) => {
                straumr_host::stream::lasting(source.kind())
            }
            Error::InvalidConfig(_)
            | Error::InvalidPath(_)
            | Error::InvalidLocalPath(_)
            | Error::ForeignHandle
            | Error::CheckpointMismatch => io::ErrorKind::InvalidInput,
            #[cfg(any(test, straumr_sftp_peer))]
            Error::WorkerCapacity { .. } => io::ErrorKind::QuotaExceeded,
            #[cfg(any(test, straumr_sftp_peer))]
            Error::WorkerSpawn { source, .. } => straumr_host::stream::lasting(source.kind()),
            Error::Local { source, .. } | Error::LocalFile { source, .. } => {
                straumr_host::stream::lasting(source.kind())
            }
            Error::Authentication(_) => io::ErrorKind::PermissionDenied,
            Error::TimedOut { .. } => io::ErrorKind::TimedOut,
            Error::Closed(_) => io::ErrorKind::ConnectionAborted,
            Error::Disconnected => io::ErrorKind::NotConnected,
            Error::Protocol { .. }
            | Error::UnsafeName(..)
            | Error::Changed(..)
            | Error::SizeMismatch { .. } => io::ErrorKind::InvalidData,
            Error::Status { code, .. } => code.io_kind(),
            Error::NotADirectory { .. } => io::ErrorKind::NotADirectory,
            Error::Unsupported(_) | Error::SizeUnknown { .. } => io::ErrorKind::Unsupported,
            Error::Connect(_)
            | Error::HostKey(_)
            | Error::Unconfirmed { .. }
            | Error::DirectoryCheck { .. }
            | Error::PartialRead { .. }
            | Error::PartialWrite { .. }
            | Error::Unsettled { .. }
            | Error::CommitUnknown { .. }
            | Error::Internal(_)
            | Error::LimitExceeded(_)
            | Error::TemporaryNameCollision
            | Error::RandomUnavailable(_) => io::ErrorKind::Other,
        };
        io::Error::new(kind, error)
    }
}

impl From<PathFault> for Error {
    fn from(fault: PathFault) -> Self {
        Self::InvalidPath(fault)
    }
}

impl From<LocalPathFault> for Error {
    fn from(fault: LocalPathFault) -> Self {
        Self::InvalidLocalPath(fault)
    }
}

impl From<InvalidConfig> for Error {
    fn from(invalid: InvalidConfig) -> Self {
        Self::InvalidConfig(invalid)
    }
}

#[cfg(any(test, straumr_sftp_peer))]
impl From<LaunchError> for Error {
    fn from(error: LaunchError) -> Self {
        let session = None;
        match error {
            LaunchError::Capacity { role, limit } => Self::WorkerCapacity {
                role,
                limit,
                session,
            },
            LaunchError::Thread { role, source } => Self::WorkerSpawn {
                session,
                role,
                source,
            },
        }
    }
}

impl Error {
    /// What a session of this client refused. This is no `From`: whoever drives a session
    /// himself can ask it too early, and behind a client that is a mistake of this crate.
    pub(super) fn of_session(error: SessionError) -> Self {
        match error {
            SessionError::NotReady => Self::Internal(InternalFault::EarlyRequest),
            SessionError::Ended | SessionError::OutputEnded => Self::Disconnected,
            SessionError::ForeignHandle => Self::ForeignHandle,
            SessionError::Unsupported(extension) => {
                Self::Unsupported(Capability::Extension(extension))
            }
            SessionError::Limit(limit) => Self::LimitExceeded(match limit {
                SessionLimit::Outstanding(most) => Limit::Outstanding(most),
                SessionLimit::Cleanup(most) => Limit::Cleanup(most),
                SessionLimit::ReplyBytes(most) => Limit::ReplyBytes(most),
                SessionLimit::Request(long) => Limit::RequestTooLong {
                    operation: long.operation,
                    limit: long.limit,
                },
            }),
            SessionError::Protocol { violation, session } => Self::Protocol {
                violation,
                session: Some(session),
            },
            SessionError::Misuse(misuse) => Self::Internal(InternalFault::Session(misuse)),
            SessionError::ReplyType => Self::Internal(InternalFault::ReplyType),
        }
    }
}

/// An end stays in the session until delivery. A dropped call loses only
/// its context, even if it has already learned that the connection failed.
#[derive(Debug)]
pub(crate) enum Fault {
    Call(Error),
    End(Vec<Frame>),
}

#[derive(Debug)]
pub(crate) enum Frame {
    Unconfirmed(Mutation),
    Unsettled(DroppedChanges),
    PartialWrite(crate::model::Confirmed),
    PartialRead(crate::model::Delivered),
    CommitUnknown(RemotePath, RemotePath),
    DirectoryCheck(Box<Error>),
}

impl Frame {
    fn wrap(self, error: Error) -> Error {
        let source = Box::new(error);
        match self {
            Self::Unconfirmed(change) => Error::Unconfirmed { change, source },
            Self::Unsettled(dropped) => Error::Unsettled {
                dropped,
                source: Some(source),
            },
            Self::PartialWrite(confirmed) => Error::PartialWrite { confirmed, source },
            Self::PartialRead(delivered) => Error::PartialRead { delivered, source },
            Self::CommitUnknown(target, temporary) => Error::CommitUnknown {
                target,
                temporary,
                source,
            },
            Self::DirectoryCheck(creation) => Error::DirectoryCheck { creation, source },
        }
    }
}

impl From<Error> for Fault {
    fn from(error: Error) -> Self {
        Self::Call(error)
    }
}

impl Fault {
    pub(crate) fn unconfirmed(&self) -> bool {
        match self {
            Self::Call(error) => matches!(error, Error::Unconfirmed { .. }),
            Self::End(frames) => matches!(frames.last(), Some(Frame::Unconfirmed(_))),
        }
    }

    pub(crate) fn within(self, frame: Frame) -> Self {
        match self {
            Self::Call(error) => frame.wrap(error).into(),
            Self::End(mut frames) => {
                frames.push(frame);
                Self::End(frames)
            }
        }
    }

    pub(crate) fn deliver(self, end: impl FnOnce() -> Error) -> Error {
        match self {
            Self::Call(error) => error,
            Self::End(frames) => frames
                .into_iter()
                .fold(end(), |error, frame| frame.wrap(error)),
        }
    }
}

/// What the client's own functions give.
pub(crate) type Res<T> = std::result::Result<T, Fault>;

macro_rules! categories {
    ($( $(#[$attr:meta])* $variant:ident),* $(,)?) => {
        /// Classification without private details.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum ErrorKind {
            $( $(#[$attr])* #[doc=concat!("See [`Error::",stringify!($variant),"`].")] $variant,)*
        }
        impl Error {
            /// Category of the outer error.
            pub fn kind(&self) -> ErrorKind {
                match self { $( $(#[$attr])* Self::$variant { .. } => ErrorKind::$variant,)* }
            }
        }
    };
}

categories! {
    InvalidConfig,
    InvalidPath,
    InvalidLocalPath,
    ForeignHandle,
    CheckpointMismatch,
    Internal,
    RandomUnavailable,
    TemporaryNameCollision,
#[cfg(any(test, straumr_sftp_peer))]
WorkerCapacity,
#[cfg(any(test, straumr_sftp_peer))]
WorkerSpawn,
    Connect,
    HostKey,
    Authentication,
    TimedOut,
    Closed,
    Disconnected,
    Protocol,
    UnsafeName,
    Status,
    Unconfirmed,
    DirectoryCheck,
    PartialRead,
    PartialWrite,
    Unsettled,
    NotADirectory,
    Unsupported,
    SizeUnknown,
    LimitExceeded,
    Changed,
    SizeMismatch,
    Local,
    LocalFile,
    CommitUnknown,
}

/// Bounded fields safe for diagnostic output.
#[derive(Debug, Clone, Copy)]
pub struct ErrorMetadata {
    /// Outer error.
    pub kind: ErrorKind,
    /// Attempt that failed.
    pub session: Option<straumr_base::ids::SessionId>,
    /// Server refusal.
    pub status: Option<StatusCode>,
    dropped: Option<DroppedCounts>,
}
impl fmt::Display for ErrorMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} session={:?} status={:?}",
            self.kind, self.session, self.status
        )?;
        if let Some(dropped) = self.dropped {
            write!(f, " {dropped:?}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
