//! Errors, and the sanitizing of text that came from the other side.

use std::{fmt, io};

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
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
    /// The `ssh` process could not be started.
    Spawn(io::Error),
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
        /// The code, one of [`crate::wire::status`].
        code: u32,
        /// The server's text, with control characters escaped.
        message: String,
        /// The request that was refused.
        operation: &'static str,
        /// The path it named, if it named one.
        path: String,
    },
    /// The server lacks an extension the operation needs.
    Unsupported(&'static str),
    /// A limit the caller set, or a fixed limit of this crate, was reached.
    LimitExceeded(&'static str),
    /// The remote file is not the one the transfer began with. Bytes already
    /// delivered must be discarded; the checkpoint has been reset.
    Changed(String),
    /// After an upload the remote file does not have the expected size.
    SizeMismatch {
        /// Bytes sent.
        expected: u64,
        /// Size the server reports.
        actual: u64,
    },
    /// Reading the local source or writing the local sink failed.
    Local(io::Error),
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
    /// Whether the server said that the file does not exist.
    pub fn is_not_found(&self) -> bool {
        self.status() == Some(crate::wire::status::NO_SUCH_FILE)
    }

    /// Whether the server denied permission.
    pub fn is_permission_denied(&self) -> bool {
        self.status() == Some(crate::wire::status::PERMISSION_DENIED)
    }

    /// The server's status code, if it answered with one.
    pub fn status(&self) -> Option<u32> {
        match self {
            Error::Status { code, .. } => Some(*code),
            _ => None,
        }
    }

    /// Whether the session cannot be used after this error.
    pub fn is_fatal(&self) -> bool {
        matches!(
            self,
            Error::Spawn(_)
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
            Error::InvalidPath(text) => write!(f, "invalid remote path: {text}"),
            Error::Spawn(error) => write!(f, "cannot start ssh: {error}"),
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
                if message.is_empty() {
                    write!(f, "SFTP status {code}")
                } else {
                    write!(f, "{message} (SFTP status {code})")
                }
            }
            Error::Unsupported(what) => write!(f, "the server does not support {what}"),
            Error::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
            Error::Changed(text) => write!(f, "the remote file changed: {text}"),
            Error::SizeMismatch { expected, actual } => {
                write!(f, "sent {expected} bytes but the remote file has {actual}")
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
            Error::Spawn(error) | Error::Local(error) => Some(error),
            Error::CommitUnknown { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        use crate::wire::status;
        let kind = match &error {
            Error::InvalidConfig(_) | Error::InvalidPath(_) => io::ErrorKind::InvalidInput,
            Error::Spawn(inner) | Error::Local(inner) => inner.kind(),
            Error::Connect(_) | Error::HostKey(_) => io::ErrorKind::ConnectionRefused,
            Error::Authentication(_) => io::ErrorKind::PermissionDenied,
            Error::TimedOut(_) => io::ErrorKind::TimedOut,
            Error::Closed(_) | Error::CommitUnknown { .. } => io::ErrorKind::ConnectionAborted,
            Error::Disconnected => io::ErrorKind::NotConnected,
            Error::Protocol(_) | Error::Changed(_) | Error::SizeMismatch { .. } => {
                io::ErrorKind::InvalidData
            }
            Error::Status { code, .. } => match *code {
                status::NO_SUCH_FILE => io::ErrorKind::NotFound,
                status::PERMISSION_DENIED => io::ErrorKind::PermissionDenied,
                status::OP_UNSUPPORTED => io::ErrorKind::Unsupported,
                _ => io::ErrorKind::Other,
            },
            Error::Unsupported(_) => io::ErrorKind::Unsupported,
            Error::LimitExceeded(_) => io::ErrorKind::Other,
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
