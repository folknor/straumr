//! Errors, and the sanitizing of text that came from the other side.

use std::{fmt, io};

use crate::wire::{Extension, StatusCode};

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
    /// How the process ended, when it had ended by the time of the report.
    pub exit: Option<String>,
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
    pub operation: &'static str,
    /// The standard I/O error category.
    pub kind: io::ErrorKind,
    /// The platform error number, when the OS supplied one.
    pub os_code: Option<i32>,
}

impl PipeFailure {
    pub(crate) fn new(operation: &'static str, error: &io::Error) -> Self {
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
            if self.exit.is_none() && self.message.is_empty() {
                return Ok(());
            }
            f.write_str(": ")?;
        }
        match (&self.exit, self.message.is_empty()) {
            (Some(exit), true) => write!(f, "{exit}, with no message"),
            (Some(exit), false) => write!(f, "{} ({exit})", self.message),
            (None, true) => f.write_str("no further detail"),
            (None, false) => f.write_str(&self.message),
        }
    }
}

/// Everything that can go wrong.
///
/// After [`Error::TimedOut`], [`Error::Closed`] or [`Error::Protocol`] the
/// connection is gone. If that happened during a request that changes
/// something on the server, the change may or may not have been made.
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
    /// A time limit expired. The text says which.
    TimedOut(&'static str),
    /// The connection ended while the session was in use.
    Closed(Failure),
    /// An earlier failure ended this session. Connect again.
    Disconnected,
    /// The server broke the protocol.
    Protocol(String),
    /// The server refused a request.
    Status {
        /// The server's outcome code.
        code: StatusCode,
        /// The server's text, with control characters escaped.
        message: String,
        /// The request that was refused.
        operation: &'static str,
        /// The path it named, if it named one.
        path: String,
    },
    /// A path exists but is not a directory.
    NotADirectory {
        /// The path that was expected to be a directory.
        path: String,
    },
    /// The server lacks a capability the operation needs.
    Unsupported(Capability),
    /// A limit the caller set, or a fixed limit of this crate, was reached.
    LimitExceeded(&'static str),
    /// The remote file is not the one the transfer began with. Bytes already
    /// delivered must be discarded. Resumable transfers reset the checkpoint.
    Changed(String),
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
        temporary: Vec<u8>,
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

    /// Whether the session cannot be used after this error.
    pub fn is_fatal(&self) -> bool {
        matches!(
            self,
            Error::WorkerSpawn { .. }
                | Error::Spawn { .. }
                | Error::Connect(_)
                | Error::HostKey(_)
                | Error::Authentication(_)
                | Error::TimedOut(_)
                | Error::Closed(_)
                | Error::Disconnected
                | Error::Protocol(_)
                | Error::CommitUnknown { .. }
        )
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
            Error::Protocol(text) => write!(f, "SFTP protocol error: {text}"),
            Error::Status {
                code,
                message,
                operation,
                path,
            } => {
                write!(f, "{operation}")?;
                if !path.is_empty() {
                    write!(f, " {path}")?;
                }
                write!(f, ": ")?;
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
                "lost the connection while publishing {}; the outcome is unknown: {source}",
                sanitize(temporary)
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
            Error::Protocol(_) | Error::Changed(_) | Error::SizeMismatch { .. } => {
                io::ErrorKind::InvalidData
            }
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
