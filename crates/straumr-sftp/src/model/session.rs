/// An operation on the local transport or subprocess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SftpPipeOp {
    /// Reading SFTP output.
    ReadOutput,
    /// Writing SFTP input.
    WriteInput,
    /// Flushing SFTP input.
    FlushInput,
    /// Shutting down SFTP input.
    ShutdownInput,
    /// Reading process stderr.
    ReadStderr,
    /// Copying the collected diagnostic tail to a caller-owned sink.
    WriteDiagnostics,
    /// Looking whether the SFTP process has ended, while the session lives.
    Wait,
}

impl SftpPipeOp {
    /// Whether failure ends the SFTP byte stream.
    pub const fn is_transport(self) -> bool {
        match self {
            Self::ReadOutput | Self::WriteInput | Self::FlushInput | Self::ShutdownInput => true,
            Self::ReadStderr | Self::WriteDiagnostics | Self::Wait => false,
        }
    }
}

impl std::fmt::Display for SftpPipeOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ReadOutput => "reading SFTP output",
            Self::WriteInput => "writing SFTP input",
            Self::FlushInput => "flushing SFTP input",
            Self::ShutdownInput => "shutting down SFTP input",
            Self::WriteDiagnostics => "writing collected process diagnostics",
            Self::ReadStderr => "reading process stderr",
            Self::Wait => "waiting for the SFTP process",
        })
    }
}

/// The deadline that expired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SftpTimeout {
    /// Connecting to the server.
    Connect,
    /// The deadline for the session has passed.
    Deadline,
    /// No progress from the server.
    Idle,
}

impl std::fmt::Display for SftpTimeout {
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
pub enum SftpEnd {
    /// The transport ended during opening without a more specific verdict.
    Connect,
    /// SSH refused the host key.
    HostKey,
    /// SSH reported a login refusal.
    Authentication,
    /// A session deadline expired.
    TimedOut(SftpTimeout),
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
pub struct SftpStatusCode(u32);

macro_rules! codes {
    ($(#[$doc:meta] $name:ident = $number:literal,)*) => {
        #[allow(non_upper_case_globals)]
        impl SftpStatusCode {
            $(#[$doc] pub const $name: Self = Self($number);)*
        }

        impl std::fmt::Debug for SftpStatusCode {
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

impl SftpStatusCode {
    /// Decode a status code from its wire number.
    pub const fn from_raw(code: u32) -> Self {
        Self(code)
    }

    /// Return the wire number for this status code.
    pub const fn as_raw(self) -> u32 {
        self.0
    }

    #[doc(hidden)]
    pub const fn client_only(self) -> bool {
        matches!(self, Self::NoConnection | Self::ConnectionLost)
    }

    #[doc(hidden)]
    pub const fn denied(self) -> bool {
        matches!(self, Self::PermissionDenied)
    }

    #[doc(hidden)]
    pub const fn io_kind(self) -> std::io::ErrorKind {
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
