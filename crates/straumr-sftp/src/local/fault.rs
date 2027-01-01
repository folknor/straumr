//! What can go wrong with a local file, or with the reader or writer of a caller.

use std::{fmt, io};

use crate::cause::IoCause;

/// An operation on the local source or sink of a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LocalOp {
    /// Opening the file to upload.
    OpenSource,
    /// Opening or checking the download destination.
    OpenTarget,
    /// Positioning a local file at the checkpoint.
    Seek,
    /// Truncating the destination to the checkpoint.
    Resize,
    /// Reading the source of an upload.
    ReadSource,
    /// Writing to the sink of a download. A local file is opened by the first
    /// write or flush.
    WriteSink,
    /// Flushing the sink of a download.
    FlushSink,
}

impl fmt::Display for LocalOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OpenSource => "opening the upload source",
            Self::OpenTarget => "opening the download target",
            Self::Seek => "seeking to the local checkpoint",
            Self::Resize => "resizing the download target",
            Self::ReadSource => "reading the upload source",
            Self::WriteSink => "writing the download sink",
            Self::FlushSink => "flushing the download sink",
        })
    }
}

/// Local file or adapter failure.
#[derive(Debug, Clone)]
pub enum LocalFault {
    /// The original OS or adapter error.
    Io(IoCause),
    /// A terminal pipe event was followed by WouldBlock.
    TerminalReadiness,
    /// The opened object is not a regular file.
    NotRegular,
    /// A checkpoint requires a longer prefix.
    ShortPrefix {
        /// Minimum required bytes.
        required: crate::model::Offset,
        /// Observed length.
        actual: crate::model::ByteCount,
    },
    /// Adapter reported more bytes than its buffer.
    Count {
        /// Buffer length.
        offered: crate::model::Offered,
        /// Reported progress.
        claimed: crate::model::Claimed,
    },
}
impl LocalFault {
    /// Original I/O cause, for a failure of the system or supplied adapter.
    pub fn as_io(&self) -> Option<&io::Error> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
    pub(crate) fn transport(error: io::Error) -> Self {
        straumr_host::stream::over(error).into()
    }

    /// Classification for conversion to standard I/O errors.
    pub fn kind(&self) -> io::ErrorKind {
        match self {
            Self::Io(e) => e.kind(),
            Self::NotRegular => io::ErrorKind::InvalidInput,
            Self::ShortPrefix { .. } => io::ErrorKind::InvalidData,
            Self::Count { .. } | Self::TerminalReadiness => io::ErrorKind::Other,
        }
    }
    pub(crate) fn cause(&self) -> &(dyn std::error::Error + 'static) {
        match self {
            Self::Io(e) => &**e,
            _ => self,
        }
    }
}
impl From<io::Error> for LocalFault {
    fn from(e: io::Error) -> Self {
        Self::Io(e.into())
    }
}
impl From<io::ErrorKind> for LocalFault {
    fn from(e: io::ErrorKind) -> Self {
        Self::Io(e.into())
    }
}
impl fmt::Display for LocalFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => fmt::Display::fmt(&**e, f),
            Self::TerminalReadiness => f.write_str("the pipe failed without saying why"),
            Self::NotRegular => f.write_str("expected a regular local file"),
            Self::ShortPrefix { required, actual } => write!(
                f,
                "checkpoint requires {required} bytes but the file has {actual}"
            ),
            Self::Count { offered, claimed } => write!(
                f,
                "adapter reported {claimed} bytes for a buffer of {offered}"
            ),
        }
    }
}
impl std::error::Error for LocalFault
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for LocalFault {}

/// Why a path cannot be a [`LocalPath`](crate::LocalPath).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum LocalPathFault {
    /// It is empty.
    Empty,
    /// It, or the directory that it counts from, holds a NUL byte.
    Nul,
    /// The directory that it counts from is not absolute.
    RelativeBase,
    /// It counts from the current directory of a Windows drive, as `D:file` does.
    DriveRelative,
    /// It ends with a separator, `.` or `..`, or is a root, so it can name only a directory.
    NamesDirectory,
    /// The system would change the name, or it is in a namespace without ordinary files.
    /// This is found on Windows only.
    Reinterpreted,
    /// The system could not make it absolute, or say what the working directory is.
    Unresolved(IoCause),
}

impl fmt::Display for LocalPathFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "it is empty",
            Self::Nul => "it holds a NUL byte",
            Self::RelativeBase => "its base directory is not absolute",
            Self::DriveRelative => "it is relative to a drive",
            Self::NamesDirectory => "it names a directory",
            Self::Reinterpreted => "the system takes it for another path",
            Self::Unresolved(_) => "it cannot be made absolute",
        })
    }
}

impl std::error::Error for LocalPathFault
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unresolved(source) => Some(&**source),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for LocalPathFault {}
