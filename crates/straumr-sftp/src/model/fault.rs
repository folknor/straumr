//! Why something cannot be a remote path.

use std::fmt;

/// Why a remote path cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathFault {
    /// It is empty.
    Empty,
    /// It holds a NUL byte.
    Nul,
    /// It does not name a file.
    MissingFileName,
    /// The name is `.` or `..` or contains a slash.
    InvalidComponent,
    /// The server returned more than two dot entries in a directory.
    ExcessDotEntries,
}

impl fmt::Display for PathFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "it is empty",
            Self::Nul => "it holds a NUL byte",
            Self::ExcessDotEntries => "the server returned more than two dot entries",
            Self::InvalidComponent => "the name is . or .. or contains a slash",
            Self::MissingFileName => "it does not name a file",
        })
    }
}

impl std::error::Error for PathFault
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for PathFault {}
