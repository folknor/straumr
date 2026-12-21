//! Errors, and the sanitizing of text that came from the other side.

use std::{fmt, io};

use crate::RemotePath;
use crate::proto::{Extension, StatusCode};

/// The SFTP request that the server refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Op {
    /// Open a file.
    Open,
    /// Close a file or directory.
    Close,
    /// Read file data.
    Read,
    /// Write file data.
    Write,
    /// Read attributes without following symlinks.
    Lstat,
    /// Read attributes of an open file.
    Fstat,
    /// Set attributes by path.
    SetStat,
    /// Set attributes of an open file.
    FsetStat,
    /// Open a directory.
    OpenDir,
    /// Read directory entries.
    ReadDir,
    /// Remove a file.
    Remove,
    /// Create a directory.
    Mkdir,
    /// Remove a directory.
    Rmdir,
    /// Resolve a path.
    RealPath,
    /// Read attributes following symlinks.
    Stat,
    /// Rename using the protocol's ordinary rename.
    Rename,
    /// Read a symbolic link target.
    ReadLink,
    /// Create a symbolic link.
    Symlink,
    /// Rename with replacement.
    PosixRename,
    /// Flush an open file to storage.
    Fsync,
    /// Read file system statistics.
    StatVfs,
    /// Create a hard link.
    HardLink,
    /// Query server limits.
    Limits,
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Open => "open",
            Self::Close => "close",
            Self::Read => "read",
            Self::Write => "write",
            Self::Lstat => "lstat",
            Self::Fstat => "fstat",
            Self::SetStat => "setstat",
            Self::FsetStat => "fsetstat",
            Self::OpenDir => "opendir",
            Self::ReadDir => "readdir",
            Self::Remove => "remove",
            Self::Mkdir => "mkdir",
            Self::Rmdir => "rmdir",
            Self::RealPath => "realpath",
            Self::Stat => "stat",
            Self::Rename => "rename",
            Self::ReadLink => "readlink",
            Self::Symlink => "symlink",
            Self::PosixRename => "posix-rename",
            Self::Fsync => "fsync",
            Self::StatVfs => "statvfs",
            Self::HardLink => "hardlink",
            Self::Limits => "limits",
        })
    }
}

/// An operation on the local transport or subprocess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeOp {
    /// Reading SFTP output.
    ReadOutput,
    /// Writing SFTP input.
    WriteInput,
    /// Flushing SFTP input.
    FlushInput,
    /// Reading process stderr.
    ReadStderr,
    /// Waiting for the SFTP process.
    Wait,
    /// Killing the SFTP process.
    Kill,
    /// Reaping the SFTP process.
    Reap,
    /// Starting the SFTP reaper.
    StartReaper,
}

impl fmt::Display for PipeOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ReadOutput => "reading SFTP output",
            Self::WriteInput => "writing SFTP input",
            Self::FlushInput => "flushing SFTP input",
            Self::ReadStderr => "reading process stderr",
            Self::Wait => "waiting for the SFTP process",
            Self::Kill => "killing the SFTP process",
            Self::Reap => "reaping the SFTP process",
            Self::StartReaper => "starting the SFTP reaper",
        })
    }
}

/// The deadline that expired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Timeout {
    /// Connecting to the server.
    Connect,
    /// The deadline for the session has passed.
    Deadline,
    /// No progress from the server.
    Idle,
}

impl fmt::Display for Timeout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Connect => "connecting to the server",
            Self::Deadline => "the deadline for the session has passed",
            Self::Idle => "no progress from the server",
        })
    }
}

/// Why the transfer no longer matches its checkpoint or opening metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// File size allowed by the caller.
    MaxSize {
        /// Maximum bytes, including any resumed prefix.
        limit: u64,
    },
    /// Directory entry count allowed by the caller.
    MaxEntries {
        /// Maximum entries, excluding dot entries.
        limit: usize,
    },
    /// Fixed memory budget for directory listings.
    ListingBytes,
    /// Ordinary request slots.
    Outstanding,
    /// Abandoned handle close reserve.
    Cleanup,
    /// Encoded request or field size.
    RequestTooLong,
    /// File offset exceeds 64 bits.
    Offset,
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MaxSize { limit } => write!(f, "the file exceeds {limit} bytes"),
            Self::MaxEntries { limit } => {
                write!(f, "too many entries in a directory (limit {limit})")
            }
            Self::ListingBytes => f.write_str("directory listing exceeds its byte budget"),
            Self::Outstanding => f.write_str("too many outstanding requests"),
            Self::Cleanup => f.write_str("too many handles to clean up"),
            Self::RequestTooLong => f.write_str("the request is too long"),
            Self::Offset => f.write_str("a file offset beyond 64 bits"),
        }
    }
}

/// A server capability required by an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    /// Support for the required extension version.
    Extension(Extension),
    /// Reporting the size of an open file.
    OpenFileSize,
}

/// The result of an SFTP operation.
pub type Result<T> = std::result::Result<T, Error>;

/// What is known about a connection that failed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Failure {
    /// Process exit code, if observed.
    pub exit_code: Option<i32>,
    /// Terminating Unix signal, if observed.
    pub signal: Option<i32>,
    /// The end of what the process wrote to standard error, with control
    /// characters escaped. Part of it can be text chosen by the server.
    pub message: String,
    /// The first transport I/O failure, when one was observed.
    pub io: Option<PipeFailure>,
    /// The first error stopping or reaping the process, if observed.
    pub cleanup: Option<PipeFailure>,
}

/// The local operation and OS status of an SFTP pipe failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipeFailure {
    /// The local pipe operation that failed.
    pub operation: PipeOp,
    /// The standard I/O error category.
    pub kind: io::ErrorKind,
    /// The platform error number, when the OS supplied one.
    pub os_code: Option<i32>,
}

impl PipeFailure {
    pub(crate) fn new(operation: PipeOp, error: &io::Error) -> Self {
        Self {
            operation,
            kind: error.kind(),
            os_code: error.raw_os_error(),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut detail = false;
        for error in [self.io, self.cleanup].into_iter().flatten() {
            if detail {
                f.write_str(", ")?;
            }
            write!(f, "{} failed ({:?}", error.operation, error.kind)?;
            if let Some(code) = error.os_code {
                write!(f, ", OS error {code}")?;
            }
            f.write_str(")")?;
            detail = true;
        }
        if detail {
            if self.exit_code.is_none() && self.signal.is_none() && self.message.is_empty() {
                return Ok(());
            }
            f.write_str(": ")?;
        }
        let exit = self
            .exit_code
            .map(|code| ("exit status", code))
            .or_else(|| self.signal.map(|signal| ("signal", signal)));
        match (exit, self.message.is_empty()) {
            (Some((kind, value)), true) => write!(f, "{kind}: {value}, with no message"),
            (Some((kind, value)), false) => write!(f, "{} ({kind}: {value})", self.message),
            (None, true) => f.write_str("no further detail"),
            (None, false) => f.write_str(&self.message),
        }
    }
}

/// Everything that can go wrong.
///
/// Query the client's `is_usable()` after an operation to determine whether
/// the connection can still be used.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The connection settings cannot be used. Nothing was started.
    InvalidConfig(String),
    /// A remote path is empty or holds a NUL byte. Nothing was sent.
    InvalidPath(&'static str),
    /// The handle belongs to another session.
    ForeignHandle,
    /// The checkpoint belongs to another remote path.
    CheckpointMismatch,
    /// Could not generate a temporary upload name.
    RandomUnavailable,
    /// The configured process could not be started.
    Spawn {
        /// Executable supplied to the process driver.
        program: std::ffi::OsString,
        /// Process creation error.
        source: io::Error,
    },
    /// A named SFTP driver thread could not be started.
    WorkerSpawn {
        /// Name of the driver thread.
        name: &'static str,
        /// The thread creation error.
        source: io::Error,
    },
    /// No SFTP session could be set up.
    Connect(Failure),
    /// `ssh` refused the server's host key.
    HostKey(Failure),
    /// The server refused the credentials.
    Authentication(Failure),
    /// A time limit expired.
    TimedOut(Timeout),
    /// The connection ended while the session was in use.
    Closed(Failure),
    /// An earlier failure ended this session. Connect again.
    Disconnected,
    /// The server broke the protocol.
    Protocol(String),
    /// A directory listing contained an unsafe name. The text is escaped.
    UnsafeName(String),
    /// The server refused a request.
    Status {
        /// The server's outcome code.
        code: StatusCode,
        /// The server's text, with control characters escaped.
        message: String,
        /// The request that was refused.
        operation: Op,
        /// The remote path involved.
        path: RemotePath,
    },
    /// A path exists but is not a directory.
    NotADirectory {
        /// The path that was expected to be a directory.
        path: RemotePath,
    },
    /// The server lacks a capability the operation needs.
    Unsupported(Capability),
    /// A limit the caller set, or a fixed limit of this crate, was reached.
    LimitExceeded(Limit),
    /// The remote file is not the one the transfer began with. Bytes already
    /// delivered must be discarded. Resumable transfers reset the checkpoint.
    Changed(Change),
    /// After an upload the remote file does not have the expected size.
    /// Resumable uploads reset the checkpoint.
    SizeMismatch {
        /// Bytes sent.
        expected: u64,
        /// Size the server reports.
        actual: u64,
    },
    /// Reading the local source or writing the local sink failed.
    Local(io::Error),
    /// I/O on a named local file failed.
    LocalFile {
        /// The local file involved in the operation.
        path: std::path::PathBuf,
        /// The underlying I/O error.
        source: io::Error,
    },
    /// The connection was lost while an atomic upload was being published.
    /// Either the target was replaced or the temporary file is still there.
    CommitUnknown {
        /// The temporary remote name.
        temporary: RemotePath,
        /// What ended the connection.
        source: Box<Error>,
    },
}

impl Error {
    /// Whether a resumable transfer must discard its checkpoint.
    pub fn invalidates_checkpoint(&self) -> bool {
        matches!(self, Self::Changed(_) | Self::SizeMismatch { .. })
    }

    pub(crate) fn with_local_path(self, path: &std::path::Path) -> Self {
        match self {
            Self::Local(source) => Self::LocalFile {
                path: path.to_owned(),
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
        self.status() == Some(StatusCode::PermissionDenied)
    }

    /// The server's status code, if it answered with one.
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Error::Status { code, .. } => Some(*code),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidConfig(text) => write!(f, "invalid SSH settings: {text}"),
            Error::RandomUnavailable => f.write_str("temporary upload name entropy unavailable"),
            Error::InvalidPath(text) => write!(f, "invalid remote path: {text}"),
            Error::WorkerSpawn { name, source } => write!(f, "cannot start {name}: {source}"),
            Error::ForeignHandle => f.write_str("the file belongs to another session"),
            Error::CheckpointMismatch => f.write_str("the checkpoint is for another file"),
            Error::Spawn { program, source } => write!(f, "cannot start {program:?}: {source}"),
            Error::Connect(failure) => write!(f, "cannot open an SFTP session: {failure}"),
            Error::HostKey(failure) => write!(f, "host key verification failed: {failure}"),
            Error::Authentication(failure) => write!(f, "authentication failed: {failure}"),
            Error::TimedOut(what) => write!(f, "timed out: {what}"),
            Error::Closed(failure) => write!(f, "the SFTP connection closed: {failure}"),
            Error::Disconnected => f.write_str("the SFTP session has already ended"),
            Error::UnsafeName(name) => {
                write!(f, "a directory listing holds the unsafe name {name:?}")
            }
            Error::Protocol(text) => write!(f, "SFTP protocol error: {text}"),
            Error::Status {
                code,
                message,
                operation,
                path,
            } => {
                write!(f, "{operation} {path}: ")?;
                let code = code.as_raw();
                if message.is_empty() {
                    write!(f, "SFTP status {code}")
                } else {
                    write!(f, "{message} (SFTP status {code})")
                }
            }
            Error::NotADirectory { path } => {
                write!(f, "mkdir {path}: exists and is not a directory")
            }
            Error::Unsupported(capability) => {
                let what = match capability {
                    Capability::Extension(extension) => extension.name,
                    Capability::OpenFileSize => "stating the size of an open file",
                };
                write!(f, "the server does not support {what}")
            }
            Error::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
            Error::Changed(text) => write!(f, "the remote file changed: {text}"),
            Error::SizeMismatch { expected, actual } => {
                write!(f, "sent {expected} bytes but the remote file has {actual}")
            }
            Error::LocalFile { path, source } => {
                write!(f, "local I/O on {} failed: {source}", path.display())
            }
            Error::Local(error) => write!(f, "local I/O failed: {error}"),
            Error::CommitUnknown { temporary, source } => write!(
                f,
                "lost the connection while publishing {temporary}; the outcome is unknown: {source}"
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::WorkerSpawn { source, .. }
            | Error::Spawn { source, .. }
            | Error::Local(source)
            | Error::LocalFile { source, .. } => Some(source),
            Error::CommitUnknown { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        let kind = match &error {
            Error::InvalidConfig(_)
            | Error::InvalidPath(_)
            | Error::ForeignHandle
            | Error::CheckpointMismatch => io::ErrorKind::InvalidInput,
            Error::WorkerSpawn { source, .. }
            | Error::Spawn { source, .. }
            | Error::Local(source)
            | Error::LocalFile { source, .. } => source.kind(),
            Error::Connect(_) | Error::HostKey(_) => io::ErrorKind::ConnectionRefused,
            Error::Authentication(_) => io::ErrorKind::PermissionDenied,
            Error::TimedOut(_) => io::ErrorKind::TimedOut,
            Error::Closed(_) | Error::CommitUnknown { .. } => io::ErrorKind::ConnectionAborted,
            Error::Disconnected => io::ErrorKind::NotConnected,
            Error::Protocol(_)
            | Error::UnsafeName(_)
            | Error::Changed(_)
            | Error::SizeMismatch { .. } => io::ErrorKind::InvalidData,
            Error::Status { code, .. } => match *code {
                StatusCode::NoSuchFile => io::ErrorKind::NotFound,
                StatusCode::PermissionDenied => io::ErrorKind::PermissionDenied,
                StatusCode::OpUnsupported => io::ErrorKind::Unsupported,
                _ => io::ErrorKind::Other,
            },
            Error::NotADirectory { .. } => io::ErrorKind::NotADirectory,
            Error::Unsupported(_) => io::ErrorKind::Unsupported,
            Error::LimitExceeded(_) | Error::RandomUnavailable => io::ErrorKind::Other,
        };
        io::Error::new(kind, error)
    }
}

/// Text for a log or a terminal: no control characters besides newline.
pub(crate) fn sanitize(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for c in String::from_utf8_lossy(bytes).chars() {
        if c.is_control() && c != '\n' {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// As [`sanitize`], on one line.
pub(crate) fn sanitize_line(bytes: &[u8]) -> String {
    sanitize(bytes).replace('\n', "\\n")
}

pub(crate) fn protocol(text: impl Into<String>) -> Error {
    Error::Protocol(text.into())
}
