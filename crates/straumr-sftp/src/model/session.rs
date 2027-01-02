//! What a session, its pipes and its server are said to have done.

#[cfg(any(test, straumr_sftp_peer))]
/// An operation on the local transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PipeOp {
    /// Reading SFTP output.
    ReadOutput,
    /// Writing SFTP input.
    WriteInput,
    /// Flushing SFTP input.
    FlushInput,
    /// Shutting down SFTP input.
    ShutdownInput,
}

#[cfg(any(test, straumr_sftp_peer))]
impl std::fmt::Display for PipeOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ReadOutput => "reading SFTP output",
            Self::WriteInput => "writing SFTP input",
            Self::FlushInput => "flushing SFTP input",
            Self::ShutdownInput => "shutting down SFTP input",
        })
    }
}

/// The deadline that expired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimeoutKind {
    /// Opening SSH and SFTP on the connected stream.
    Connect,
    /// The deadline for the session has passed.
    Deadline,
    /// No complete SFTP reply or confirmed output during the idle budget.
    Idle,
}

impl std::fmt::Display for TimeoutKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Connect => "connecting to the server",
            Self::Deadline => "the deadline for the session has passed",
            Self::Idle => "no progress from the server",
        })
    }
}

/// What ended an SFTP client session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionEnd {
    /// The transport ended during opening without a more specific verdict.
    Connect,
    /// SSH could not establish the server identity.
    HostKey,
    /// SSH login failed, including local signing errors.
    Authentication,
    /// A session deadline expired.
    TimedOut(TimeoutKind),
    /// The transport ended after opening.
    Transport,
    /// The client rejected a protocol message.
    Protocol,
    /// A local failure prevented further work.
    Local,
    /// The caller finished closing the session.
    Closed,
    /// The caller dropped a session that was still open, or gave up opening one.
    Dropped,
}

/// The outcome code in an SFTP status reply. Unknown codes retain their number.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StatusCode(u32);

macro_rules! codes {
    ($(#[$doc:meta] $name:ident = $number:literal,)*) => {
        #[allow(non_upper_case_globals)]
        impl StatusCode {
            $(#[$doc] pub const $name: Self = Self($number);)*
        }

        impl std::fmt::Debug for StatusCode {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match *self {
                    $(Self::$name => f.write_str(stringify!($name)),)*
                    Self(raw) => f.debug_tuple("Other").field(&raw).finish(),
                }
            }
        }
    };
}

codes! {
    /// Success.
    Ok = 0,
    /// The end of a file or of a listing.
    Eof = 1,
    /// The path does not exist.
    NoSuchFile = 2,
    /// Access was denied.
    PermissionDenied = 3,
    /// Any failure without a code of its own.
    Failure = 4,
    /// The server could not parse the request.
    BadMessage = 5,
    /// A client-side code; a server should not send it.
    NoConnection = 6,
    /// A client-side code; a server should not send it.
    ConnectionLost = 7,
    /// The server does not implement the request.
    OpUnsupported = 8,
}

impl StatusCode {
    /// Decode a status code from its wire number.
    pub const fn from_raw(code: u32) -> Self {
        Self(code)
    }

    /// Return the wire number for this status code.
    pub const fn as_raw(self) -> u32 {
        self.0
    }

    pub(crate) const fn client_only(self) -> bool {
        matches!(self, Self::NoConnection | Self::ConnectionLost)
    }

    pub(crate) const fn denied(self) -> bool {
        matches!(self, Self::PermissionDenied)
    }

    pub(crate) const fn io_kind(self) -> std::io::ErrorKind {
        use std::io::ErrorKind;
        if self.means_absent() {
            ErrorKind::NotFound
        } else if self.denied() {
            ErrorKind::PermissionDenied
        } else if self.means_unsupported() {
            ErrorKind::Unsupported
        } else {
            ErrorKind::Other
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
