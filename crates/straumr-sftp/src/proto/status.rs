/// The outcome code in an SFTP status reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatusCode {
    /// Success.
    Ok,
    /// The end of a file or of a listing.
    Eof,
    /// The path does not exist.
    NoSuchFile,
    /// Access was denied.
    PermissionDenied,
    /// Any failure without a code of its own.
    Failure,
    /// The server could not parse the request.
    BadMessage,
    /// A client-side code; a server should not send it.
    NoConnection,
    /// A client-side code; a server should not send it.
    ConnectionLost,
    /// The server does not implement the request.
    OpUnsupported,
    /// An unrecognized code, preserved as sent.
    Other(u32),
}

impl StatusCode {
    /// Decode a status code from its wire number.
    pub const fn from_raw(code: u32) -> Self {
        match code {
            0 => Self::Ok,
            1 => Self::Eof,
            2 => Self::NoSuchFile,
            3 => Self::PermissionDenied,
            4 => Self::Failure,
            5 => Self::BadMessage,
            6 => Self::NoConnection,
            7 => Self::ConnectionLost,
            8 => Self::OpUnsupported,
            other => Self::Other(other),
        }
    }

    /// Return the wire number for this status code.
    pub const fn as_raw(self) -> u32 {
        match self {
            Self::Ok => 0,
            Self::Eof => 1,
            Self::NoSuchFile => 2,
            Self::PermissionDenied => 3,
            Self::Failure => 4,
            Self::BadMessage => 5,
            Self::NoConnection => 6,
            Self::ConnectionLost => 7,
            Self::OpUnsupported => 8,
            Self::Other(other) => other,
        }
    }

    /// Whether the server reported a missing path.
    pub const fn means_absent(self) -> bool {
        matches!(self, Self::NoSuchFile)
    }

    /// Whether the server explicitly reported an unsupported request.
    pub const fn means_unsupported(self) -> bool {
        matches!(self, Self::OpUnsupported)
    }
}

/// The outcome the server gives for a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// The server's outcome code.
    pub code: StatusCode,
    /// The server's text, as sent.
    pub message: Vec<u8>,
}
